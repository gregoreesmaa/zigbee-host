//! Pure-Rust `#![no_std]` + `alloc` Zigbee PRO Coordinator Host speaking OpenThread Multi-IID
//! Spinel (`IID 1`), organized along Zigbee PRO (`05-3474-23`) & BDB (`13-0402`) protocol layers.
//!
//! Designed specifically for MultiPAN (Thread + Zigbee on a single radio):
//! - `MAX_END_DEVICE_CHILDREN = 0` (`end_device_capacity = false` in beacons) so sleepy end
//!   devices attach to mains-powered routers instead of the MultiPAN coordinator.
//! - ZCL `disable_default_response = true` by default to cut Zigbee airtime by ~40%.
//! - Storm Shaper with 2s token-bucket NWK broadcast limiter, 100 ms multi-bulb Groupcast
//!   coalescer, state-aware deduplication, and paced APS unicast queue with bounded retries.

#![no_std]
#![forbid(unsafe_code)]

extern crate alloc;
#[cfg(test)]
extern crate std;

pub mod aps_zcl;
pub(crate) mod fxhash;
pub mod green_power;
pub mod host;
pub mod nwk;
pub mod persist;
pub mod storm_shaper;

/// IEEE 802.15.4 MAC-layer constants and association/beacon parameters
/// (IEEE 802.15.4-2015 §7.5 & Zigbee PRO `05-3474-23` §3.6.1).
pub mod mac {
    pub use crate::host::{
        BEACON_COOLDOWN_CLOSED_US, BEACON_COOLDOWN_OPEN_US, MAC_ASSOC_STATUS_PAN_ACCESS_DENIED,
        MAC_ASSOC_STATUS_PAN_AT_CAPACITY, MAC_ASSOC_STATUS_SUCCESS, MAC_CMD_ASSOCIATION_REQUEST,
        MAC_CMD_ASSOCIATION_RESPONSE, MAC_CMD_DATA_REQUEST, MAC_TRANSACTION_PERSISTENCE_TIME_US,
    };
}

/// Zigbee PRO Network (NWK) layer framing, routing, beacons, and neighbor tables
/// (Zigbee PRO `05-3474-23` Chapter 3).
pub mod nwk_layer {
    pub use crate::nwk::{
        build_end_device_timeout_req_cmd, build_end_device_timeout_rsp_cmd, build_leave_cmd,
        build_link_status_cmd, build_mtorr_cmd, build_network_status_cmd, build_rejoin_request_cmd,
        build_rejoin_response_cmd, build_route_reply_cmd, build_route_request_cmd,
        encode_zigbee_beacon_payload, end_device_timeout_secs, is_green_power_nwk_fcf,
        is_interpan_nwk_fcf, parse_end_device_timeout_req_cmd, parse_end_device_timeout_rsp_cmd,
        parse_leave_cmd, parse_link_status_cmd, parse_network_status_cmd, parse_rejoin_request_cmd,
        parse_rejoin_response_cmd, parse_route_reply_cmd, parse_route_request_cmd,
        parse_zigbee_beacon_payload, DeviceType, EndDeviceTimeoutReqCmd, EndDeviceTimeoutRspCmd,
        LeaveCmd, LinkStatusEntry, NeighborEntry, NeighborTable, NetworkStatusCmd,
        NwkDiscoverRoute, NwkError, NwkFrameControl, NwkFrameType, NwkHeader, RejoinRequestCmd,
        RejoinResponseCmd, RouteReplyCmd, RouteRequestCmd, SourceRouteCache, SourceRouteSubframe,
        ZigbeeBeaconPayload, ED_TIMEOUT_PARENT_END_DEVICE_TIMEOUT_REQ_KEEPALIVE,
        ED_TIMEOUT_PARENT_MAC_DATA_POLL_KEEPALIVE, ED_TIMEOUT_STATUS_INCORRECT_VALUE,
        ED_TIMEOUT_STATUS_SUCCESS, LINK_STATUS_MAX_ENTRIES, LINK_STATUS_MAX_MISSED,
        LINK_STATUS_PERIOD_US, MAX_END_DEVICE_CHILDREN, MAX_SOURCE_ROUTES_PER_DEST,
        MAX_SOURCE_ROUTE_HOPS, NWK_CMD_END_DEVICE_TIMEOUT_REQ, NWK_CMD_END_DEVICE_TIMEOUT_RSP,
        NWK_CMD_LEAVE, NWK_CMD_LINK_STATUS, NWK_CMD_NETWORK_STATUS, NWK_CMD_REJOIN_REQUEST,
        NWK_CMD_REJOIN_RESPONSE, NWK_CMD_ROUTE_RECORD, NWK_CMD_ROUTE_REPLY, NWK_CMD_ROUTE_REQUEST,
        NWK_INTERPAN_FCF, NWK_STATUS_MANY_TO_ONE_ROUTE_FAILURE, NWK_STATUS_NO_ROUTE_AVAILABLE,
        NWK_STATUS_SOURCE_ROUTE_FAILURE,
    };
}

/// Zigbee Application Support Sub-layer (APS) & Cluster Library (ZCL) codecs
/// (Zigbee PRO `05-3474-23` §2.2 & Zigbee Cluster Library).
pub mod aps {
    pub use crate::aps_zcl::{
        build_aps_ack_into, build_aps_tunnel_data, build_zcl_read_attributes,
        build_zcl_read_attributes_response, parse_aps_tunnel_data, parse_zcl_read_attributes,
        parse_zcl_read_attributes_response, scan_zcl_read_attr_rsp_on_off, scan_zcl_report_on_off,
        ApsDeliveryMode, ApsDupTable, ApsFrameType, ApsHeader, ApsTunnelData, ApsZclError,
        AttributeReport, MoveToLevelWithOnOff, OnOffCmd, ReadAttributeStatusRecord,
        ReportingConfig, ZclDirection, ZclFrameType, ZclHeader, ZclValue, APS_CMD_TUNNEL_DATA,
        APS_DUP_TTL_US, APS_STATUS_SECURITY_FAIL, APS_STATUS_SUCCESS, CLUSTER_COLOR_CONTROL,
        CLUSTER_GREEN_POWER, CLUSTER_GROUPS, CLUSTER_LEVEL_CONTROL, CLUSTER_ON_OFF,
        CLUSTER_TOUCHLINK, ENDPOINT_GREEN_POWER, PROFILE_GP, PROFILE_HA, PROFILE_ZDO, PROFILE_ZLL,
        REPORTING_DISABLED_INTERVAL, ZCL_ATTR_ON_OFF, ZCL_CMD_COLOR_MOVE_TO_COLOR,
        ZCL_CMD_COLOR_MOVE_TO_COLOR_TEMPERATURE, ZCL_CMD_COLOR_MOVE_TO_HUE_AND_SATURATION,
        ZCL_CMD_LEVEL_MOVE_TO_LEVEL, ZCL_CMD_LEVEL_MOVE_TO_LEVEL_WITH_ON_OFF,
        ZCL_CMD_READ_ATTRIBUTES, ZCL_CMD_READ_ATTRIBUTES_RESPONSE, ZCL_STATUS_SUCCESS,
    };
}

/// Zigbee PRO Security Services & BDB Trust Center Link Key / Install Code primitives
/// (Zigbee PRO `05-3474-23` Chapter 4 & BDB `13-0402` §10).
pub mod security {
    pub use crate::aps_zcl::{
        build_transport_link_key_aps, decrypt_aps_command_payload_into,
        derive_install_code_link_key, derive_key_load_key, derive_key_verify_hash,
        parse_transport_link_key_aps, zigbee_alliance_09_key_load_key,
        zigbee_alliance_09_key_transport_key, zigbee_install_code_crc16, ConfirmKeyCommand,
        RequestKeyCommand, TransportKeyCommand, TransportLinkKeyCommand, UpdateDeviceCommand,
        UpdateDeviceStatus, VerifyKeyCommand, APS_CMD_CONFIRM_KEY, APS_CMD_REQUEST_KEY,
        APS_CMD_UPDATE_DEVICE, APS_CMD_VERIFY_KEY, REQUEST_KEY_TYPE_TC_LINK_KEY,
        TRANSPORT_KEY_TYPE_TC_LINK_KEY, ZIGBEE_ALLIANCE_09_KEY, ZIGBEE_ALLIANCE_09_KEY_LOAD_KEY,
        ZIGBEE_ALLIANCE_09_KEY_TRANSPORT_KEY,
    };
    pub use crate::nwk::{
        build_zigbee_nonce, decrypt_nwk_frame, decrypt_nwk_frame_into,
        decrypt_nwk_frame_with_cipher, encrypt_nwk_frame, encrypt_nwk_frame_into,
        encrypt_nwk_frame_with_cipher, NwkAuxSecHeader, ZigbeeKeyType,
    };
}

/// Zigbee Device Objects (ZDO) discovery & commissioning codecs
/// (Zigbee PRO `05-3474-23` §2.4).
pub mod zdo {
    pub use crate::aps_zcl::{
        build_mgmt_lqi_req, build_mgmt_rtg_req, build_node_desc_req, build_power_desc_req,
        build_zdo_mgmt_permit_joining_req, parse_match_desc_req_header, parse_mgmt_lqi_req,
        parse_mgmt_rtg_req, parse_node_desc_req, parse_power_desc_req,
        parse_zdo_mgmt_permit_joining_req, ActiveEpRsp, AddrRsp, DeviceAnnce, IeeeAddrReq,
        MatchDescReq, MatchDescRsp, MgmtLqiNeighborEntry, MgmtLqiRsp, MgmtRtgEntry, MgmtRtgRsp,
        NodeDescRsp, NodeDescriptor, NwkAddrReq, PowerDescRsp, SimpleDescRsp, SimpleDescriptor,
        COORDINATOR_POWER_DESC, MGMT_LQI_MAX_ENTRIES_PER_RSP, MGMT_RTG_MAX_ENTRIES_PER_RSP,
        PROFILE_ZDO, ZDO_ACTIVE_EP_REQ, ZDO_ACTIVE_EP_RSP, ZDO_CLUSTER_MGMT_PERMIT_JOINING_REQ,
        ZDO_IEEE_ADDR_REQ, ZDO_IEEE_ADDR_RSP, ZDO_MATCH_DESC_REQ, ZDO_MATCH_DESC_RSP,
        ZDO_MGMT_LQI_REQ, ZDO_MGMT_LQI_RSP, ZDO_MGMT_RTG_REQ, ZDO_MGMT_RTG_RSP, ZDO_NODE_DESC_REQ,
        ZDO_NODE_DESC_RSP, ZDO_NWK_ADDR_REQ, ZDO_NWK_ADDR_RSP, ZDO_POWER_DESC_REQ,
        ZDO_POWER_DESC_RSP, ZDO_SIMPLE_DESC_REQ, ZDO_SIMPLE_DESC_RSP, ZDO_STATUS_INVALID_EP,
        ZDO_STATUS_SUCCESS,
    };
}

pub use aps_zcl::{
    build_aps_ack_into, build_aps_tunnel_data, build_mgmt_lqi_req, build_mgmt_rtg_req,
    build_node_desc_req, build_power_desc_req, build_transport_link_key_aps,
    build_zcl_read_attributes, build_zcl_read_attributes_response,
    build_zdo_mgmt_permit_joining_req, decrypt_aps_command_payload_into,
    derive_install_code_link_key, derive_key_load_key, derive_key_verify_hash,
    parse_aps_tunnel_data, parse_match_desc_req_header, parse_mgmt_lqi_req, parse_mgmt_rtg_req,
    parse_node_desc_req, parse_power_desc_req, parse_transport_link_key_aps,
    parse_zcl_read_attributes, parse_zcl_read_attributes_response,
    parse_zdo_mgmt_permit_joining_req, scan_zcl_read_attr_rsp_on_off, scan_zcl_report_on_off,
    zigbee_alliance_09_key_load_key, zigbee_alliance_09_key_transport_key,
    zigbee_install_code_crc16, ActiveEpRsp, AddrRsp, ApsDeliveryMode, ApsDupTable, ApsFrameType,
    ApsHeader, ApsTunnelData, ApsZclError, AttributeReport, ConfirmKeyCommand, DeviceAnnce,
    IeeeAddrReq, MatchDescReq, MatchDescRsp, MgmtLqiNeighborEntry, MgmtLqiRsp, MgmtRtgEntry,
    MgmtRtgRsp, MoveToLevelWithOnOff, NodeDescRsp, NodeDescriptor, NwkAddrReq, OnOffCmd,
    PowerDescRsp, ReadAttributeStatusRecord, ReportingConfig, RequestKeyCommand, SimpleDescRsp,
    SimpleDescriptor, TransportKeyCommand, TransportLinkKeyCommand, UpdateDeviceCommand,
    UpdateDeviceStatus, VerifyKeyCommand, ZclDirection, ZclFrameType, ZclHeader, ZclValue,
    APS_CMD_CONFIRM_KEY, APS_CMD_REQUEST_KEY, APS_CMD_TUNNEL_DATA, APS_CMD_UPDATE_DEVICE,
    APS_CMD_VERIFY_KEY, APS_DUP_TTL_US, APS_STATUS_SECURITY_FAIL, APS_STATUS_SUCCESS,
    CLUSTER_COLOR_CONTROL, CLUSTER_GROUPS, CLUSTER_LEVEL_CONTROL, CLUSTER_ON_OFF,
    CLUSTER_TOUCHLINK, COORDINATOR_POWER_DESC, MGMT_LQI_MAX_ENTRIES_PER_RSP,
    MGMT_RTG_MAX_ENTRIES_PER_RSP, PROFILE_HA, PROFILE_ZDO, PROFILE_ZLL,
    REPORTING_DISABLED_INTERVAL, REQUEST_KEY_TYPE_TC_LINK_KEY, TRANSPORT_KEY_TYPE_TC_LINK_KEY,
    ZCL_ATTR_ON_OFF, ZCL_CMD_COLOR_MOVE_TO_COLOR, ZCL_CMD_COLOR_MOVE_TO_COLOR_TEMPERATURE,
    ZCL_CMD_COLOR_MOVE_TO_HUE_AND_SATURATION, ZCL_CMD_LEVEL_MOVE_TO_LEVEL,
    ZCL_CMD_LEVEL_MOVE_TO_LEVEL_WITH_ON_OFF, ZCL_CMD_READ_ATTRIBUTES,
    ZCL_CMD_READ_ATTRIBUTES_RESPONSE, ZCL_STATUS_SUCCESS, ZDO_ACTIVE_EP_REQ, ZDO_ACTIVE_EP_RSP,
    ZDO_CLUSTER_MGMT_PERMIT_JOINING_REQ, ZDO_IEEE_ADDR_REQ, ZDO_IEEE_ADDR_RSP, ZDO_MATCH_DESC_REQ,
    ZDO_MATCH_DESC_RSP, ZDO_MGMT_LQI_REQ, ZDO_MGMT_LQI_RSP, ZDO_MGMT_RTG_REQ, ZDO_MGMT_RTG_RSP,
    ZDO_NODE_DESC_REQ, ZDO_NODE_DESC_RSP, ZDO_NWK_ADDR_REQ, ZDO_NWK_ADDR_RSP, ZDO_POWER_DESC_REQ,
    ZDO_POWER_DESC_RSP, ZDO_SIMPLE_DESC_REQ, ZDO_SIMPLE_DESC_RSP, ZDO_STATUS_INVALID_EP,
    ZDO_STATUS_SUCCESS, ZIGBEE_ALLIANCE_09_KEY, ZIGBEE_ALLIANCE_09_KEY_LOAD_KEY,
    ZIGBEE_ALLIANCE_09_KEY_TRANSPORT_KEY,
};
pub use green_power::{
    build_gp_nonce, decrypt_gp_frame_into, encode_gp_frame_into, encrypt_gp_frame_into,
    parse_gp_frame, GpAppId, GpDirection, GpError, GpFrame, GpFrameType, GpReplayTable,
    GpSecurityLevel, CLUSTER_GREEN_POWER, ENDPOINT_GREEN_POWER, GP_CCM_SECURITY_CONTROL,
    GP_NWK_FCF_AUTO_COMM_BIT, GP_NWK_FCF_EXT_BIT, GP_NWK_FCF_MASK_TYPE, GP_NWK_FCF_PROTO_VER_GP,
    GP_NWK_FCF_PROTO_VER_MASK, GP_REPLAY_CAP, PROFILE_GP,
};
pub use host::{
    HostError, HostEvent, RxApsMeta, ZigbeeHost, ZigbeeHostConfig, BEACON_COOLDOWN_CLOSED_US,
    BEACON_COOLDOWN_OPEN_US, LINK_STATUS_JITTER_US, MAC_ASSOC_STATUS_PAN_ACCESS_DENIED,
    MAC_ASSOC_STATUS_PAN_AT_CAPACITY, MAC_ASSOC_STATUS_SUCCESS, MAC_CMD_ASSOCIATION_REQUEST,
    MAC_CMD_ASSOCIATION_RESPONSE, MAC_CMD_DATA_REQUEST, MAC_TRANSACTION_PERSISTENCE_TIME_US,
    MAX_INDIRECT_TX_PER_DEVICE, SNAPSHOT_FC_SAFETY_JUMP,
};
pub use nwk::{
    build_end_device_timeout_req_cmd, build_end_device_timeout_rsp_cmd, build_leave_cmd,
    build_link_status_cmd, build_mtorr_cmd, build_network_status_cmd, build_rejoin_request_cmd,
    build_rejoin_response_cmd, build_route_reply_cmd, build_route_request_cmd, build_zigbee_nonce,
    decrypt_nwk_frame, decrypt_nwk_frame_into, decrypt_nwk_frame_with_cipher,
    encode_zigbee_beacon_payload, encrypt_nwk_frame, encrypt_nwk_frame_into,
    encrypt_nwk_frame_with_cipher, end_device_timeout_secs, is_green_power_nwk_fcf,
    is_interpan_nwk_fcf, parse_end_device_timeout_req_cmd, parse_end_device_timeout_rsp_cmd,
    parse_leave_cmd, parse_link_status_cmd, parse_network_status_cmd, parse_rejoin_request_cmd,
    parse_rejoin_response_cmd, parse_route_reply_cmd, parse_route_request_cmd,
    parse_zigbee_beacon_payload, DeviceType, EndDeviceTimeoutReqCmd, EndDeviceTimeoutRspCmd,
    LeaveCmd, LinkStatusEntry, NeighborEntry, NeighborTable, NetworkStatusCmd, NwkAuxSecHeader,
    NwkDiscoverRoute, NwkError, NwkFrameControl, NwkFrameType, NwkHeader, RejoinRequestCmd,
    RejoinResponseCmd, RouteReplyCmd, RouteRequestCmd, SourceRouteCache, SourceRouteSubframe,
    ZigbeeBeaconPayload, ZigbeeKeyType, ED_TIMEOUT_PARENT_END_DEVICE_TIMEOUT_REQ_KEEPALIVE,
    ED_TIMEOUT_PARENT_MAC_DATA_POLL_KEEPALIVE, ED_TIMEOUT_STATUS_INCORRECT_VALUE,
    ED_TIMEOUT_STATUS_SUCCESS, LINK_STATUS_MAX_ENTRIES, LINK_STATUS_MAX_MISSED,
    LINK_STATUS_PERIOD_US, MAX_END_DEVICE_CHILDREN, MAX_SOURCE_ROUTES_PER_DEST,
    MAX_SOURCE_ROUTE_HOPS, NWK_CMD_END_DEVICE_TIMEOUT_REQ, NWK_CMD_END_DEVICE_TIMEOUT_RSP,
    NWK_CMD_LEAVE, NWK_CMD_LINK_STATUS, NWK_CMD_NETWORK_STATUS, NWK_CMD_REJOIN_REQUEST,
    NWK_CMD_REJOIN_RESPONSE, NWK_CMD_ROUTE_RECORD, NWK_CMD_ROUTE_REPLY, NWK_CMD_ROUTE_REQUEST,
    NWK_INTERPAN_FCF, NWK_STATUS_MANY_TO_ONE_ROUTE_FAILURE, NWK_STATUS_NO_ROUTE_AVAILABLE,
    NWK_STATUS_SOURCE_ROUTE_FAILURE,
};
pub use persist::{
    decode_snapshot, encode_snapshot, encode_snapshot_into, snapshot_encoded_len,
    CoordinatorSnapshot, DeviceSnapshotEntry, MemNvStore, NvError, NvStore, SNAPSHOT_MAGIC,
    SNAPSHOT_VERSION,
};
pub use storm_shaper::{
    BroadcastTokenBucket, BroadcastTx, CoalescedZclCmd, ScheduledTx, StormShaper,
    StormShaperConfig, StormShaperStats, UnicastTx, DEFAULT_STATE_TTL_US,
    DEFAULT_VERIFICATION_DELAY_US, DEFAULT_VERIFICATION_STAGGER_US,
    DEFAULT_VERIFICATION_TIMEOUT_US,
};

#[cfg(test)]
mod tests {
    use super::*;
    use crate::aps_zcl::{
        aes_mmo_hash, build_active_ep_req, build_aps_ack, build_simple_desc_req,
        build_transport_key_aps, build_zcl_add_group, build_zcl_configure_reporting,
        build_zcl_move_to_level_with_on_off, build_zcl_on_off, build_zcl_report_attributes,
        parse_active_ep_req, parse_aps_ack, parse_simple_desc_req, parse_transport_key_aps,
        parse_zcl_add_group, parse_zcl_configure_reporting, parse_zcl_move_to_level_with_on_off,
        parse_zcl_on_off, parse_zcl_report_attributes, ZCL_CMD_CONFIGURE_REPORTING,
        ZCL_CMD_REPORT_ATTRIBUTES, ZCL_TYPE_BOOL, ZCL_TYPE_UINT16, ZCL_TYPE_UINT8,
        ZDO_DEVICE_ANNCE,
    };
    use crate::host::{COORDINATOR_SHORT_ADDR, MAC_CMD_BEACON_REQUEST};
    use crate::nwk::parse_route_record_cmd;
    use alloc::format;
    use alloc::string::ToString;
    use alloc::vec;
    use alloc::vec::Vec;
    use ieee802154_core::aes_ccm::CcmError;
    use ieee802154_core::frame::{
        build_frame, parse_frame, Addr, AddrMode, FrameBuilder, FrameControl, FrameType,
        FrameVersion, MAX_PSDU_LEN,
    };
    use ieee802154_core::spinel::{
        decode_spinel_frame, encode_spinel_frame, Iid, SpinelCmd, SpinelFrame, SpinelHeader,
        SpinelProp,
    };

    const TEST_NWK_KEY: [u8; 16] = [
        0x01, 0x03, 0x05, 0x07, 0x09, 0x0B, 0x0D, 0x0F, 0x00, 0x02, 0x04, 0x06, 0x08, 0x0A, 0x0C,
        0x0D,
    ];
    const COORD_IEEE: u64 = 0x0012_4B00_14A5_0001;
    const DEVICE_IEEE: u64 = 0x0015_8D00_0234_5678;

    fn wrap_device_spinel_data(
        pan_id: u16,
        src_short: u16,
        src_ieee: u64,
        nwk_key: &[u8; 16],
        frame_counter: u32,
        nwk_frame_type: NwkFrameType,
        payload: &[u8],
    ) -> Vec<u8> {
        let mut nwk_fcf = if nwk_frame_type == NwkFrameType::Command {
            NwkFrameControl::command_secured()
        } else {
            NwkFrameControl::data_secured()
        };
        nwk_fcf.security = true;
        let nwk_hdr = NwkHeader {
            frame_ctrl: nwk_fcf,
            dst_addr: COORDINATOR_SHORT_ADDR,
            src_addr: src_short,
            radius: 10,
            seq_num: 42,
            dst_ieee: None,
            src_ieee: None,
            multicast_ctrl: None,
            source_route: None,
        };
        let aux = NwkAuxSecHeader::network_key(frame_counter, src_ieee, 0);
        let enc_nwk = encrypt_nwk_frame(&nwk_hdr, &aux, payload, nwk_key).unwrap();

        let mac_builder = FrameBuilder {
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
            seq_num: Some(7),
            dst_pan_id: Some(pan_id),
            dst_addr: Addr::Short(COORDINATOR_SHORT_ADDR),
            src_pan_id: None,
            src_addr: Addr::Short(src_short),
            aux_security: None,
            header_ies: &[],
            payload: &enc_nwk,
        };
        let mut psdu = [0u8; MAX_PSDU_LEN];
        let psdu_len = build_frame(&mac_builder, &mut psdu).unwrap();

        let sp = SpinelFrame {
            header: SpinelHeader::new(Iid::Zigbee, 0),
            cmd: SpinelCmd::PropValueIs,
            prop: Some(SpinelProp::StreamRaw),
            payload: &psdu[..psdu_len],
        };
        let mut raw = vec![0u8; psdu_len + 16];
        let sp_len = encode_spinel_frame(&sp, &mut raw).unwrap();
        raw.truncate(sp_len);
        raw
    }

    fn encrypt_aps_cmd_for_test(
        aps_counter: u8,
        aps_fc: u32,
        src_ieee: u64,
        extended_nonce: bool,
        key: &[u8; 16],
        plaintext: &[u8],
    ) -> Vec<u8> {
        use ieee802154_core::aes_ccm::{ccm_star_encrypt, SecurityLevel};

        let aps_hdr = ApsHeader::command(aps_counter, true, false).encode();
        let aux = NwkAuxSecHeader {
            key_type: ZigbeeKeyType::DataKey,
            extended_nonce,
            sec_ctrl_upper: 0,
            frame_counter: aps_fc,
            source_ieee: if extended_nonce { Some(src_ieee) } else { None },
            key_seq_num: None,
        };
        let mut aad = Vec::with_capacity(aps_hdr.len() + aux.encoded_len());
        aad.extend_from_slice(&aps_hdr);
        aad.extend_from_slice(&aux.encode_crypto());
        let mut ct = plaintext.to_vec();
        let nonce = build_zigbee_nonce(src_ieee, aps_fc, aux.sec_ctrl_crypto());
        let mut mic = [0u8; 4];
        ccm_star_encrypt(
            key,
            &nonce,
            &aad,
            &mut ct,
            SecurityLevel::EncMic32,
            &mut mic,
        )
        .unwrap();
        let mut out = aps_hdr;
        out.extend_from_slice(&aux.encode_wire());
        out.extend_from_slice(&ct);
        out.extend_from_slice(&mic);
        out
    }

    #[test]
    fn nwk_ccm_star_encrypt_decrypt_and_tamper_rejection() {
        let hdr = NwkHeader {
            frame_ctrl: NwkFrameControl::data_secured(),
            dst_addr: 0x1234,
            src_addr: 0x0000,
            radius: 30,
            seq_num: 9,
            dst_ieee: None,
            src_ieee: None,
            multicast_ctrl: None,
            source_route: None,
        };
        let aux = NwkAuxSecHeader::network_key(0x0000_0042, COORD_IEEE, 0);
        let plaintext = b"zigbee-aps-zcl-payload-bytes";

        let encrypted = encrypt_nwk_frame(&hdr, &aux, plaintext, &TEST_NWK_KEY).unwrap();
        // Verify nonce layout: src_ieee_le(8) | frame_counter_le(4) | sec_ctrl(1)
        let nonce = build_zigbee_nonce(COORD_IEEE, 0x0000_0042, aux.sec_ctrl_crypto());
        assert_eq!(&nonce[0..8], &COORD_IEEE.to_le_bytes());
        assert_eq!(&nonce[8..12], &0x0000_0042u32.to_le_bytes());
        assert_eq!(nonce[12], aux.sec_ctrl_crypto());

        // Valid decryption
        let dec = decrypt_nwk_frame(&encrypted, &TEST_NWK_KEY, None).unwrap();
        assert_eq!(dec.header, hdr);
        assert_eq!(dec.aux_sec, Some(aux));
        assert_eq!(dec.payload, plaintext);

        // Tamper ciphertext byte -> AuthFailed
        let mut bad_ct = encrypted.clone();
        let ct_idx = bad_ct.len() - 6;
        bad_ct[ct_idx] ^= 0x01;
        assert_eq!(
            decrypt_nwk_frame(&bad_ct, &TEST_NWK_KEY, None),
            Err(NwkError::Crypto(CcmError::AuthFailed))
        );

        // Tamper MIC byte -> AuthFailed
        let mut bad_mic = encrypted.clone();
        *bad_mic.last_mut().unwrap() ^= 0x80;
        assert_eq!(
            decrypt_nwk_frame(&bad_mic, &TEST_NWK_KEY, None),
            Err(NwkError::Crypto(CcmError::AuthFailed))
        );

        // Tamper NWK header (AAD) -> AuthFailed
        let mut bad_aad = encrypted.clone();
        bad_aad[2] ^= 0x10;
        assert_eq!(
            decrypt_nwk_frame(&bad_aad, &TEST_NWK_KEY, None),
            Err(NwkError::Crypto(CcmError::AuthFailed))
        );

        // Wrong network key -> AuthFailed
        let mut wrong_key = TEST_NWK_KEY;
        wrong_key[0] ^= 0xFF;
        assert_eq!(
            decrypt_nwk_frame(&encrypted, &wrong_key, None),
            Err(NwkError::Crypto(CcmError::AuthFailed))
        );
    }

    #[test]
    fn beacon_encoding_sets_end_device_capacity_false_for_multipan() {
        assert_eq!(MAX_END_DEVICE_CHILDREN, 0);
        let beacon = ZigbeeBeaconPayload::for_coordinator(COORD_IEEE, 3, 0, 0);
        assert!(beacon.router_capacity);
        assert!(!beacon.end_device_capacity);

        let encoded = encode_zigbee_beacon_payload(&beacon);
        assert_eq!(encoded[0], 0x00); // Zigbee Protocol ID
        assert_eq!(encoded[1], 0x22); // Stack Profile 2 | Protocol Version 2
        assert_ne!(encoded[2] & (1 << 2), 0); // router_capacity = true
        assert_eq!(encoded[2] & (1 << 7), 0); // end_device_capacity = false

        let decoded = parse_zigbee_beacon_payload(&encoded).unwrap();
        assert_eq!(decoded, beacon);
    }

    #[test]
    fn neighbor_table_source_route_link_status_and_mtorr() {
        let mut table = NeighborTable::new();
        table.upsert(NeighborEntry {
            short_addr: 0x2000,
            ext_addr: Some(0xAAAA),
            device_type: DeviceType::Router,
            incoming_cost: 1,
            outgoing_cost: 2,
            age: 0,
            lqi: 240,
            last_seen_us: 1_000,
        });
        table.upsert(NeighborEntry {
            short_addr: 0x1000,
            ext_addr: Some(0xBBBB),
            device_type: DeviceType::Router,
            incoming_cost: 1,
            outgoing_cost: 1,
            age: 0,
            lqi: 255,
            last_seen_us: 1_000,
        });
        table.upsert(NeighborEntry {
            short_addr: 0x3000,
            ext_addr: Some(0xCCCC),
            device_type: DeviceType::EndDevice,
            incoming_cost: 3,
            outgoing_cost: 3,
            age: 0,
            lqi: 180,
            last_seen_us: 1_000,
        });

        let routers = table.sorted_routers();
        assert_eq!(routers.len(), 2);
        assert_eq!(routers[0].short_addr, 0x1000);
        assert_eq!(routers[1].short_addr, 0x2000);

        let ls_entries: Vec<LinkStatusEntry> = routers
            .iter()
            .map(|r| LinkStatusEntry {
                neighbor_addr: r.short_addr,
                incoming_cost: r.incoming_cost,
                outgoing_cost: r.outgoing_cost,
            })
            .collect();
        let ls_bytes = build_link_status_cmd(&ls_entries, true, true);
        let (first, last, parsed_ls) = parse_link_status_cmd(&ls_bytes).unwrap();
        assert!(first && last);
        assert_eq!(parsed_ls, ls_entries);

        let mtorr = build_mtorr_cmd(7, true);
        assert_eq!(mtorr[0], 0x01); // Route Request
        assert_eq!(mtorr[1], 0x08); // many_to_one = 1 (with route record table)
        assert_eq!(mtorr[2], 7);
        assert_eq!(u16::from_le_bytes([mtorr[3], mtorr[4]]), 0xFFFC);

        let mut sr_cache = SourceRouteCache::new();
        let rr_payload = [NWK_CMD_ROUTE_RECORD, 2, 0x00, 0x10, 0x00, 0x20];
        let relays = parse_route_record_cmd(&rr_payload).unwrap();
        assert_eq!(relays, vec![0x1000, 0x2000]);
        sr_cache.insert(0x4567, relays, 5_000);
        let sub = sr_cache.build_subframe(0x4567).unwrap();
        assert_eq!(sub.relay_index, 1);
        assert_eq!(sub.relays, vec![0x1000, 0x2000]);
    }

    #[test]
    fn trust_center_transport_key_aps_ccm_roundtrip_and_tamper_rejection() {
        assert_eq!(&ZIGBEE_ALLIANCE_09_KEY, b"ZigBeeAlliance09");
        let cmd = TransportKeyCommand {
            network_key: TEST_NWK_KEY,
            key_seq_num: 1,
            dst_ieee: DEVICE_IEEE,
            src_ieee: COORD_IEEE,
        };
        let aps_bytes =
            build_transport_key_aps(&cmd, 0x15, 0x0000_0007, &ZIGBEE_ALLIANCE_09_KEY).unwrap();

        let (aps_hdr, fc, decoded) =
            parse_transport_key_aps(&aps_bytes, &ZIGBEE_ALLIANCE_09_KEY, None).unwrap();
        assert_eq!(aps_hdr.frame_type, ApsFrameType::Command);
        assert!(aps_hdr.security);
        assert_eq!(aps_hdr.aps_counter, 0x15);
        assert_eq!(fc, 7);
        assert_eq!(decoded, cmd);

        // Tamper 1 bit -> AuthFailed
        let mut tampered = aps_bytes.clone();
        tampered[20] ^= 0x01;
        assert_eq!(
            parse_transport_key_aps(&tampered, &ZIGBEE_ALLIANCE_09_KEY, None),
            Err(ApsZclError::Crypto(CcmError::AuthFailed))
        );

        // Wrong TC link key -> AuthFailed
        let wrong_tc = *b"WrongLinkKey0000";
        assert_eq!(
            parse_transport_key_aps(&aps_bytes, &wrong_tc, None),
            Err(ApsZclError::Crypto(CcmError::AuthFailed))
        );
    }

    #[test]
    fn zcl_disable_default_response_and_cluster_codecs() {
        // OnOff
        let off = build_zcl_on_off(1, OnOffCmd::Off);
        let (hdr, cmd) = parse_zcl_on_off(&off).unwrap();
        assert!(hdr.disable_default_response);
        assert_eq!(cmd, OnOffCmd::Off);

        // LevelControl MoveToLevelWithOnOff
        let lvl = build_zcl_move_to_level_with_on_off(2, 200, 15);
        let (hdr, mv) = parse_zcl_move_to_level_with_on_off(&lvl).unwrap();
        assert!(hdr.disable_default_response);
        assert_eq!(mv.level, 200);
        assert_eq!(mv.transition_time_ds, 15);

        // Groups AddGroup
        let grp = build_zcl_add_group(3, 0x1001, "Living");
        let (hdr, ag) = parse_zcl_add_group(&grp).unwrap();
        assert!(hdr.disable_default_response);
        assert_eq!(ag.group_id, 0x1001);
        assert_eq!(ag.group_name, "Living");

        // ConfigureReporting with max_interval = 0xFFFF (silence chatty plug)
        let cfg = vec![ReportingConfig::disable(0x050B, ZCL_TYPE_UINT16)];
        let cr = build_zcl_configure_reporting(4, &cfg);
        let (hdr, parsed_cfg) = parse_zcl_configure_reporting(&cr).unwrap();
        assert!(hdr.disable_default_response);
        assert_eq!(parsed_cfg.len(), 1);
        assert_eq!(parsed_cfg[0].max_interval, REPORTING_DISABLED_INTERVAL);

        // ReportAttributes
        let reports = vec![
            AttributeReport {
                attr_id: 0x0000,
                value: ZclValue::Bool(false),
            },
            AttributeReport {
                attr_id: 0x050B,
                value: ZclValue::Int16(42),
            },
        ];
        let ra = build_zcl_report_attributes(5, &reports);
        let (_, parsed_ra) = parse_zcl_report_attributes(&ra).unwrap();
        assert_eq!(parsed_ra, reports);

        // ZDO helpers
        let aep = build_active_ep_req(10, 0x1234);
        assert_eq!(parse_active_ep_req(&aep).unwrap(), (10, 0x1234));
        let sd = build_simple_desc_req(11, 0x1234, 1);
        assert_eq!(parse_simple_desc_req(&sd).unwrap(), (11, 0x1234, 1));

        // APS ACK roundtrip
        let req = ApsHeader::unicast_ha(1, 1, CLUSTER_ON_OFF, 0x77, true);
        let ack_bytes = build_aps_ack(&req);
        let ack = parse_aps_ack(&ack_bytes).unwrap();
        assert_eq!(ack.frame_type, ApsFrameType::Ack);
        assert_eq!(ack.aps_counter, 0x77);
    }

    #[test]
    fn twenty_bulb_burst_coalesces_into_single_aps_groupcast() {
        let cfg = ZigbeeHostConfig::new(0x1A62, COORD_IEEE, TEST_NWK_KEY, 15);
        let mut host = ZigbeeHost::new(cfg);

        // Register 20 living-room bulbs in Zigbee Group 0x1001.
        let bulbs: Vec<u16> = (0x2001..=0x2014).collect();
        assert_eq!(bulbs.len(), 20);
        host.register_group(0x1001, bulbs.iter().copied());

        // Mark 3 of them as already OFF to verify state-aware deduplication!
        host.update_light_state(0x2001, false);
        host.update_light_state(0x2002, false);
        host.update_light_state(0x2003, false);

        // Siri fires "turn off all 20 lights" within 40 ms (inside 100 ms coalescing window).
        let mut accepted = 0;
        for (i, &bulb) in bulbs.iter().enumerate() {
            if host.command_light_on_off(bulb, false, (i as u64) * 2_000) {
                accepted += 1;
            }
        }
        assert_eq!(accepted, 17); // 3 already-off bulbs deduplicated immediately!

        // Before coalescing window expires (at 50 ms), nothing transmitted yet.
        assert!(host.tick(50_000).is_empty());

        // At 110 ms (> 100 ms window), all 20 bulbs collapse into ONE single APS Groupcast!
        let frames = host.tick(110_000);
        assert_eq!(frames.len(), 1);
        assert_eq!(host.shaper_stats().coalesced_groupcasts, 1);
        assert_eq!(host.shaper_stats().deduped_commands, 3);

        // Verify the emitted Spinel IID 1 -> MAC -> Encrypted NWK -> APS Groupcast -> ZCL Off!
        let sp = decode_spinel_frame(&frames[0]).unwrap();
        assert_eq!(sp.header.iid, Iid::Zigbee);
        assert_eq!(sp.prop, Some(SpinelProp::StreamRaw));
        let mac = parse_frame(sp.payload).unwrap();
        assert_eq!(mac.prefix.dst_addr, Addr::Short(0xFFFF));
        let nwk = decrypt_nwk_frame(mac.payload, &TEST_NWK_KEY, None).unwrap();
        let (aps, aps_len) = ApsHeader::parse(&nwk.payload).unwrap();
        assert_eq!(aps.delivery_mode, ApsDeliveryMode::Group);
        assert_eq!(aps.group_id, Some(0x1001));
        assert!(!aps.ack_request);
        let (zcl_hdr, on_off) = parse_zcl_on_off(&nwk.payload[aps_len..]).unwrap();
        assert!(zcl_hdr.disable_default_response);
        assert_eq!(on_off, OnOffCmd::Off);
    }

    #[test]
    fn broadcast_token_bucket_throttles_to_one_per_two_seconds_with_burst_two() {
        let mut shaper = StormShaper::new(StormShaperConfig::default());

        // Enqueue 5 distinct non-coalescing broadcasts at t = 0.
        for i in 0..5u8 {
            assert!(shaper.enqueue_broadcast(BroadcastTx {
                dst_addr: 0xFFFC,
                is_nwk_command: false,
                radius: 30,
                payload: vec![0xA0, i],
            }));
        }

        // At t = 0: burst capacity is 2, but inter-broadcast spacing (500 ms = nwkPassiveAckTimeout)
        // limits emission to 1 broadcast per tick.
        let t0 = shaper.tick(0);
        assert_eq!(t0.len(), 1);
        assert_eq!(shaper.queued_broadcast_count(), 4);

        // Before 500 ms spacing -> 0 sent.
        assert!(shaper.tick(499_999).is_empty());

        // At t = 500 ms: 2nd burst token consumed -> 1 sent.
        assert_eq!(shaper.tick(500_000).len(), 1);
        assert_eq!(shaper.queued_broadcast_count(), 3);

        // At t = 1.9 s: still 0 tokens -> 0 sent.
        assert!(shaper.tick(1_900_000).is_empty());

        // At t = 2.0 s: 1 token refilled -> 1 sent.
        assert_eq!(shaper.tick(2_000_000).len(), 1);
        assert_eq!(shaper.queued_broadcast_count(), 2);

        // At t = 4.0 s: 1 more sent.
        assert_eq!(shaper.tick(4_000_000).len(), 1);
        // At t = 6.0 s: final 5th broadcast sent.
        assert_eq!(shaper.tick(6_000_000).len(), 1);
        assert_eq!(shaper.queued_broadcast_count(), 0);
        assert_eq!(shaper.stats().broadcasts_sent, 5);
    }

    #[test]
    fn aps_unicast_retry_and_ack_completion() {
        let cfg = ZigbeeHostConfig::new(0x1A62, COORD_IEEE, TEST_NWK_KEY, 15);
        let mut host = ZigbeeHost::new(cfg);

        // Send a unicast to bulb 0x3333 (not in any group).
        host.command_light_on_off(0x3333, true, 0);

        // Coalescing window expires at 100 ms -> initial unicast TX emitted.
        let initial = host.tick(100_000);
        assert_eq!(initial.len(), 1);
        assert_eq!(host.in_flight_count(), 1);

        // Extract APS counter from the emitted encrypted frame.
        let sp = decode_spinel_frame(&initial[0]).unwrap();
        let mac = parse_frame(sp.payload).unwrap();
        let nwk = decrypt_nwk_frame(mac.payload, &TEST_NWK_KEY, None).unwrap();
        let (aps, _) = ApsHeader::parse(&nwk.payload).unwrap();
        assert!(aps.ack_request);

        // Before 1,500 ms timeout -> no retry.
        assert!(host.tick(1_500_000).is_empty());

        // At 1,600 ms (1,500 ms after initial TX at 100 ms) -> retry #1 emitted.
        let retry1 = host.tick(1_600_000);
        assert_eq!(retry1.len(), 1);
        assert_eq!(host.shaper_stats().aps_retries_sent, 1);

        // Device replies with encrypted APS ACK -> completes in-flight transaction!
        let ack_payload = build_aps_ack(&aps);
        let rx_spinel = wrap_device_spinel_data(
            0x1A62,
            0x3333,
            DEVICE_IEEE,
            &TEST_NWK_KEY,
            1,
            NwkFrameType::Data,
            &ack_payload,
        );
        let ev = host.handle_spinel_rx(&rx_spinel, 1_700_000).unwrap();
        assert_eq!(
            ev,
            HostEvent::ApsAck {
                src_addr: 0x3333,
                aps_counter: aps.aps_counter,
                matched_in_flight: true,
            }
        );
        assert_eq!(host.in_flight_count(), 0);

        // No further retries after ACK.
        assert!(host.tick(5_000_000).is_empty());
        assert_eq!(host.shaper_stats().aps_acks_received, 1);
        assert_eq!(host.shaper_stats().aps_tx_failures, 0);
    }

    #[test]
    fn aps_unicast_drops_after_max_three_retries() {
        let mut shaper = StormShaper::new(StormShaperConfig::default());
        shaper.enqueue_unicast(
            0x4444,
            1,
            1,
            CLUSTER_ON_OFF,
            PROFILE_HA,
            build_zcl_on_off(1, OnOffCmd::On),
        );

        assert_eq!(shaper.tick(0).len(), 1); // initial TX
        assert_eq!(shaper.tick(1_500_000).len(), 1); // retry 1
        assert_eq!(shaper.tick(3_000_000).len(), 1); // retry 2
        assert_eq!(shaper.tick(4_500_000).len(), 1); // retry 3
        assert_eq!(shaper.tick(6_000_000).len(), 0); // exhausted -> dropped
        assert_eq!(shaper.in_flight_count(), 0);
        assert_eq!(shaper.stats().aps_retries_sent, 3);
        assert_eq!(shaper.stats().aps_tx_failures, 1);
    }

    #[test]
    fn host_init_frames_beacon_request_device_annce_and_report_attributes() {
        let cfg = ZigbeeHostConfig::new(0x1A62, COORD_IEEE, TEST_NWK_KEY, 15);
        let mut host = ZigbeeHost::new(cfg);

        // 1. Init Spinel IID 1 frames
        let init = host.init_spinel_frames();
        assert_eq!(init.len(), 5);
        let props: Vec<Option<SpinelProp>> = init
            .iter()
            .map(|raw| {
                let f = decode_spinel_frame(raw).unwrap();
                assert_eq!(f.header.iid, Iid::Zigbee);
                assert_eq!(f.cmd, SpinelCmd::PropValueSet);
                f.prop
            })
            .collect();
        assert_eq!(
            props,
            vec![
                Some(SpinelProp::PhyChan),
                Some(SpinelProp::Mac154PanId),
                Some(SpinelProp::Mac154Saddr),
                Some(SpinelProp::Mac154Laddr),
                Some(SpinelProp::MaxChildren),
            ]
        );
        // MaxChildren payload is [0]
        assert_eq!(decode_spinel_frame(&init[4]).unwrap().payload, &[0]);

        // 2. Incoming MAC Beacon Request -> Coordinator replies with end_device_capacity = false
        let req_builder = FrameBuilder {
            fcf: FrameControl {
                frame_type: FrameType::MacCommand,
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
            seq_num: Some(1),
            dst_pan_id: Some(0xFFFF),
            dst_addr: Addr::Short(0xFFFF),
            src_pan_id: None,
            src_addr: Addr::None,
            aux_security: None,
            header_ies: &[],
            payload: &[MAC_CMD_BEACON_REQUEST],
        };
        let mut req_psdu = [0u8; MAX_PSDU_LEN];
        let req_len = build_frame(&req_builder, &mut req_psdu).unwrap();
        let req_sp = SpinelFrame {
            header: SpinelHeader::new(Iid::Zigbee, 0),
            cmd: SpinelCmd::PropValueIs,
            prop: Some(SpinelProp::StreamRaw),
            payload: &req_psdu[..req_len],
        };
        let mut req_raw = vec![0u8; req_len + 16];
        let sp_len = encode_spinel_frame(&req_sp, &mut req_raw).unwrap();
        req_raw.truncate(sp_len);

        let ev = host.handle_spinel_rx(&req_raw, 1_000).unwrap();
        match ev {
            HostEvent::BeaconRequestReplied { beacon } => {
                assert!(beacon.router_capacity);
                assert!(!beacon.end_device_capacity);
            }
            other => panic!("unexpected event: {:?}", other),
        }
        let tx = host.tick(1_000);
        assert_eq!(tx.len(), 1);
        let beacon_sp = decode_spinel_frame(&tx[0]).unwrap();
        let beacon_mac = parse_frame(beacon_sp.payload).unwrap();
        assert_eq!(beacon_mac.prefix.fcf.frame_type, FrameType::Beacon);
        // Superframe(2) + GTS(1) + Pending(1) = 4 bytes before 15-byte Zigbee beacon payload
        let zb_beacon = parse_zigbee_beacon_payload(&beacon_mac.payload[4..]).unwrap();
        assert!(zb_beacon.router_capacity);
        assert!(!zb_beacon.end_device_capacity);

        // 3. Incoming ZDO Device_annce -> updates neighbor table
        let annce = DeviceAnnce {
            tsn: 1,
            nwk_addr: 0x5555,
            ieee_addr: DEVICE_IEEE,
            capability: 0b0000_1110, // FFD + mains + rx_on_when_idle
        };
        let mut zdo_aps =
            ApsHeader::zdo(ApsDeliveryMode::Broadcast, ZDO_DEVICE_ANNCE, 1, false).encode();
        zdo_aps.extend_from_slice(&annce.encode());
        let annce_rx = wrap_device_spinel_data(
            0x1A62,
            0x5555,
            DEVICE_IEEE,
            &TEST_NWK_KEY,
            10,
            NwkFrameType::Data,
            &zdo_aps,
        );
        assert_eq!(
            host.handle_spinel_rx(&annce_rx, 2_000).unwrap(),
            HostEvent::DeviceAnnounced(annce)
        );
        assert_eq!(
            host.neighbors().get(0x5555).unwrap().device_type,
            DeviceType::Router
        );

        // 4. Incoming ZCL ReportAttributes (OnOff = false) -> updates known state & deduplicates Off
        let mut rep_aps = ApsHeader::unicast_ha(1, 1, CLUSTER_ON_OFF, 2, false).encode();
        rep_aps.extend_from_slice(&build_zcl_report_attributes(
            9,
            &[AttributeReport {
                attr_id: 0x0000,
                value: ZclValue::Bool(false),
            }],
        ));
        let rep_rx = wrap_device_spinel_data(
            0x1A62,
            0x5555,
            DEVICE_IEEE,
            &TEST_NWK_KEY,
            11,
            NwkFrameType::Data,
            &rep_aps,
        );
        match host.handle_spinel_rx(&rep_rx, 3_000).unwrap() {
            HostEvent::AttributeReports { src_addr, .. } => assert_eq!(src_addr, 0x5555),
            other => panic!("unexpected event: {:?}", other),
        }
        // Now commanding 0x5555 OFF is deduplicated!
        assert!(!host.command_light_on_off(0x5555, false, 4_000));
    }

    fn wrap_raw_nwk_spinel(pan_id: u16, src_short: u16, nwk_bytes: &[u8]) -> Vec<u8> {
        let mac_builder = FrameBuilder {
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
            seq_num: Some(9),
            dst_pan_id: Some(pan_id),
            dst_addr: Addr::Short(COORDINATOR_SHORT_ADDR),
            src_pan_id: None,
            src_addr: Addr::Short(src_short),
            aux_security: None,
            header_ies: &[],
            payload: nwk_bytes,
        };
        let mut psdu = [0u8; MAX_PSDU_LEN];
        let psdu_len = build_frame(&mac_builder, &mut psdu).unwrap();
        let sp = SpinelFrame {
            header: SpinelHeader::new(Iid::Zigbee, 0),
            cmd: SpinelCmd::PropValueIs,
            prop: Some(SpinelProp::StreamRaw),
            payload: &psdu[..psdu_len],
        };
        let mut raw = vec![0u8; psdu_len + 16];
        let sp_len = encode_spinel_frame(&sp, &mut raw).unwrap();
        raw.truncate(sp_len);
        raw
    }

    #[test]
    fn reject_unsecured_wrong_key_seq_and_replayed_nwk_frames() {
        let cfg = ZigbeeHostConfig::new(0x1A62, COORD_IEEE, TEST_NWK_KEY, 15);
        let mut host = ZigbeeHost::new(cfg);

        let mut aps_payload = ApsHeader::unicast_ha(1, 1, CLUSTER_ON_OFF, 1, false).encode();
        aps_payload.extend_from_slice(&build_zcl_report_attributes(
            1,
            &[AttributeReport {
                attr_id: 0x0000,
                value: ZclValue::Bool(true),
            }],
        ));

        // 1. Unsecured NWK frame must be rejected with SecurityNotEnabled.
        let mut unsecured_fcf = NwkFrameControl::data_secured();
        unsecured_fcf.security = false;
        let unsecured_hdr = NwkHeader {
            frame_ctrl: unsecured_fcf,
            dst_addr: COORDINATOR_SHORT_ADDR,
            src_addr: 0x5555,
            radius: 10,
            seq_num: 1,
            dst_ieee: None,
            src_ieee: Some(DEVICE_IEEE),
            multicast_ctrl: None,
            source_route: None,
        };
        let mut unsecured_nwk = unsecured_hdr.encode();
        unsecured_nwk.extend_from_slice(&aps_payload);
        let unsecured_sp = wrap_raw_nwk_spinel(0x1A62, 0x5555, &unsecured_nwk);
        assert_eq!(
            host.handle_spinel_rx(&unsecured_sp, 1_000),
            Err(HostError::Nwk(NwkError::SecurityNotEnabled))
        );

        // 2. Wrong key sequence number must be rejected with InvalidKeySeqNum.
        let secured_hdr = NwkHeader {
            frame_ctrl: NwkFrameControl::data_secured(),
            dst_addr: COORDINATOR_SHORT_ADDR,
            src_addr: 0x5555,
            radius: 10,
            seq_num: 2,
            dst_ieee: None,
            src_ieee: None,
            multicast_ctrl: None,
            source_route: None,
        };
        let wrong_ksn_aux = NwkAuxSecHeader::network_key(5, DEVICE_IEEE, 1);
        let wrong_ksn_nwk =
            encrypt_nwk_frame(&secured_hdr, &wrong_ksn_aux, &aps_payload, &TEST_NWK_KEY).unwrap();
        let wrong_ksn_sp = wrap_raw_nwk_spinel(0x1A62, 0x5555, &wrong_ksn_nwk);
        assert_eq!(
            host.handle_spinel_rx(&wrong_ksn_sp, 2_000),
            Err(HostError::Nwk(NwkError::InvalidKeySeqNum(1)))
        );

        // 3. Wrong key type (DataKey instead of NetworkKey) must be rejected.
        let wrong_kt_aux = NwkAuxSecHeader {
            key_type: ZigbeeKeyType::DataKey,
            extended_nonce: true,
            sec_ctrl_upper: 0,
            frame_counter: 6,
            source_ieee: Some(DEVICE_IEEE),
            key_seq_num: None,
        };
        let wrong_kt_nwk =
            encrypt_nwk_frame(&secured_hdr, &wrong_kt_aux, &aps_payload, &TEST_NWK_KEY).unwrap();
        let wrong_kt_sp = wrap_raw_nwk_spinel(0x1A62, 0x5555, &wrong_kt_nwk);
        assert_eq!(
            host.handle_spinel_rx(&wrong_kt_sp, 2_500),
            Err(HostError::Nwk(NwkError::InvalidKeyType(
                ZigbeeKeyType::DataKey as u8
            )))
        );

        // 4. Valid frame with counter 10 succeeds.
        let rx_10 = wrap_device_spinel_data(
            0x1A62,
            0x5555,
            DEVICE_IEEE,
            &TEST_NWK_KEY,
            10,
            NwkFrameType::Data,
            &aps_payload,
        );
        assert!(host.handle_spinel_rx(&rx_10, 3_000).is_ok());

        // 5. Replaying counter 10 or sending stale counter 9 fails with ReplayDetected.
        assert_eq!(
            host.handle_spinel_rx(&rx_10, 4_000),
            Err(HostError::Nwk(NwkError::ReplayDetected))
        );
        let rx_9 = wrap_device_spinel_data(
            0x1A62,
            0x5555,
            DEVICE_IEEE,
            &TEST_NWK_KEY,
            9,
            NwkFrameType::Data,
            &aps_payload,
        );
        assert_eq!(
            host.handle_spinel_rx(&rx_9, 5_000),
            Err(HostError::Nwk(NwkError::ReplayDetected))
        );

        // 6. Forged frame with huge frame_counter (bad key / bad MIC) must NOT poison anti-replay state!
        let mut wrong_key = TEST_NWK_KEY;
        wrong_key[0] ^= 0xFF;
        let forged_max = wrap_device_spinel_data(
            0x1A62,
            0x5555,
            DEVICE_IEEE,
            &wrong_key,
            u32::MAX,
            NwkFrameType::Data,
            &aps_payload,
        );
        assert_eq!(
            host.handle_spinel_rx(&forged_max, 6_000),
            Err(HostError::Nwk(NwkError::Crypto(CcmError::AuthFailed)))
        );

        // Legitimate frame with counter 11 still succeeds after the forged attempt.
        let rx_11 = wrap_device_spinel_data(
            0x1A62,
            0x5555,
            DEVICE_IEEE,
            &TEST_NWK_KEY,
            11,
            NwkFrameType::Data,
            &aps_payload,
        );
        assert!(host.handle_spinel_rx(&rx_11, 7_000).is_ok());
    }

    #[test]
    fn outgoing_nwk_frame_counter_nv_restore_and_exhaustion() {
        // Restore counter from NV storage at 5000.
        let mut cfg = ZigbeeHostConfig::new(0x1A62, COORD_IEEE, TEST_NWK_KEY, 15);
        cfg.initial_nwk_frame_counter = 5_000;
        let mut host = ZigbeeHost::new(cfg);
        assert_eq!(host.nwk_frame_counter(), 5_000);

        host.command_light_on_off(0x3333, true, 0);
        let frames = host.tick(100_000);
        assert_eq!(frames.len(), 1);
        let sp = decode_spinel_frame(&frames[0]).unwrap();
        let mac = parse_frame(sp.payload).unwrap();
        let nwk = decrypt_nwk_frame(mac.payload, &TEST_NWK_KEY, None).unwrap();
        assert_eq!(nwk.aux_sec.unwrap().frame_counter, 5_000);
        assert_eq!(host.nwk_frame_counter(), 5_001);

        // Exhaustion at u32::MAX must never wrap around.
        let mut cfg_max = ZigbeeHostConfig::new(0x1A62, COORD_IEEE, TEST_NWK_KEY, 15);
        cfg_max.initial_nwk_frame_counter = u32::MAX - 1;
        let mut host_max = ZigbeeHost::new(cfg_max);

        host_max.command_light_on_off(0x3333, true, 0);
        let f1 = host_max.tick(100_000);
        assert_eq!(f1.len(), 1);
        let sp1 = decode_spinel_frame(&f1[0]).unwrap();
        let mac1 = parse_frame(sp1.payload).unwrap();
        let nwk1 = decrypt_nwk_frame(mac1.payload, &TEST_NWK_KEY, None).unwrap();
        assert_eq!(nwk1.aux_sec.unwrap().frame_counter, u32::MAX - 1);
        assert_eq!(host_max.nwk_frame_counter(), u32::MAX);

        // Next transmission hits FrameCounterExhausted -> no frame emitted, counter never wraps to 0.
        host_max.command_light_on_off(0x3334, true, 200_000);
        let f2 = host_max.tick(300_000);
        assert!(f2.is_empty());
        assert_eq!(host_max.nwk_frame_counter(), u32::MAX);
    }

    #[test]
    fn groupcast_no_optimistic_lockout_and_coalescer_cancels_opposite_cmd() {
        let mut shaper = StormShaper::new(StormShaperConfig::default());
        shaper.register_group(0x1001, [0x2001, 0x2002]);
        shaper.update_light_state(0x2001, true);
        shaper.update_light_state(0x2002, true);

        // Enqueue OFF for both bulbs -> coalesces into 1 unacked GroupcastOnOff.
        assert!(shaper.enqueue_light_on_off(0x2001, false, 0));
        assert!(shaper.enqueue_light_on_off(0x2002, false, 10_000));
        let out = shaper.tick(100_000);
        assert_eq!(
            out,
            vec![ScheduledTx::GroupcastOnOff {
                group_id: 0x1001,
                on: false
            }]
        );

        // Unacknowledged groupcast MUST NOT optimistically set known_light_states to false,
        // and MUST evict the contradicting `true` entry so neither OFF nor fast toggle-back ON is locked out.
        assert_eq!(shaper.known_light_state(0x2001), None);
        assert_eq!(shaper.known_light_state(0x2002), None);
        // Re-sending OFF (e.g., if groupcast was dropped on air) is accepted, not locked out!
        assert!(shaper.enqueue_light_on_off(0x2001, false, 200_000));

        // Coalescer cancel: light 0x3001 is known OFF, command ON, then command OFF inside window.
        shaper.update_light_state(0x3001, false);
        assert!(shaper.enqueue_light_on_off(0x3001, true, 210_000));
        // Re-commanding known state OFF returns false AND cancels the pending ON.
        assert!(!shaper.enqueue_light_on_off(0x3001, false, 220_000));

        // Flush at 310ms: only 0x2001 OFF should emit; 0x3001 ON was cancelled!
        let out2 = shaper.tick(310_000);
        assert_eq!(out2.len(), 1);
        match &out2[0] {
            ScheduledTx::Unicast(u) => assert_eq!(u.dst_addr, 0x2001),
            other => panic!("expected unicast for 0x2001, got {:?}", other),
        }
    }

    #[test]
    fn broadcasts_throttled_counts_each_throttled_broadcast_once() {
        let mut shaper = StormShaper::new(StormShaperConfig::default());
        for i in 0..5u8 {
            assert!(shaper.enqueue_broadcast(BroadcastTx {
                dst_addr: 0xFFFC,
                is_nwk_command: false,
                radius: 30,
                payload: vec![0xB0, i],
            }));
        }

        // t=0: 1st burst token sent (spaced 500 ms from 2nd burst token).
        assert_eq!(shaper.tick(0).len(), 1);
        // t=500 ms: 2nd burst token sent -> 0 tokens remain, 3 still queued.
        assert_eq!(shaper.tick(500_000).len(), 1);
        // t=1.0 s: spacing satisfied but 0 tokens -> 3 queued items counted as throttled once.
        assert!(shaper.tick(1_000_000).is_empty());
        assert_eq!(shaper.stats().broadcasts_throttled, 3);

        // Repeated ticks before token refill must NOT inflate broadcasts_throttled!
        for t in [1_500_000, 1_900_000] {
            assert!(shaper.tick(t).is_empty());
        }
        assert_eq!(shaper.stats().broadcasts_throttled, 3);
    }

    #[test]
    fn zcl_cluster_specific_0x0a_not_misparsed_as_report_attributes() {
        // Cluster-specific command 0x0A (e.g. ColorControl MoveToColorTemperature).
        let mut cluster_0a = ZclHeader::cluster_cmd(7, ZCL_CMD_REPORT_ATTRIBUTES).encode();
        cluster_0a.extend_from_slice(&[0xFA, 0x00, 0x0A, 0x00]);
        assert_eq!(
            parse_zcl_report_attributes(&cluster_0a),
            Err(ApsZclError::InvalidFrameControl)
        );

        // Cluster-specific command 0x06 must be rejected by parse_zcl_configure_reporting.
        let mut cluster_06 = ZclHeader::cluster_cmd(8, ZCL_CMD_CONFIGURE_REPORTING).encode();
        cluster_06.extend_from_slice(&[0x00; 8]);
        assert_eq!(
            parse_zcl_configure_reporting(&cluster_06),
            Err(ApsZclError::InvalidFrameControl)
        );

        // End-to-end through ZigbeeHost::handle_spinel_rx -> delivered as HostEvent::ZclFrame!
        let cfg = ZigbeeHostConfig::new(0x1A62, COORD_IEEE, TEST_NWK_KEY, 15);
        let mut host = ZigbeeHost::new(cfg);
        let mut aps = ApsHeader::unicast_ha(1, 1, 0x0300, 3, false).encode();
        aps.extend_from_slice(&cluster_0a);
        let rx = wrap_device_spinel_data(
            0x1A62,
            0x5555,
            DEVICE_IEEE,
            &TEST_NWK_KEY,
            1,
            NwkFrameType::Data,
            &aps,
        );
        assert_eq!(
            host.handle_spinel_rx(&rx, 1_000).unwrap(),
            HostEvent::ZclFrame {
                src_addr: 0x5555,
                src_ep: 1,
                cluster_id: 0x0300,
                payload: cluster_0a,
            }
        );
    }

    #[test]
    fn configure_reporting_disable_includes_analog_reportable_change() {
        let analog_u16 = ReportingConfig::disable(0x050B, ZCL_TYPE_UINT16);
        assert_eq!(analog_u16.reportable_change, vec![0x00, 0x00]);

        let analog_u8 = ReportingConfig::disable(0x0000, ZCL_TYPE_UINT8);
        assert_eq!(analog_u8.reportable_change, vec![0x00]);

        let discrete_bool = ReportingConfig::disable(0x0000, ZCL_TYPE_BOOL);
        assert!(discrete_bool.reportable_change.is_empty());

        let configs = vec![analog_u16, discrete_bool, analog_u8];
        let encoded = build_zcl_configure_reporting(12, &configs);
        let (hdr, parsed) = parse_zcl_configure_reporting(&encoded).unwrap();
        assert_eq!(hdr.frame_type, ZclFrameType::Global);
        assert_eq!(parsed, configs);

        // Missing reportable_change on disabled analog attribute must fail with TooShort.
        let truncated = &encoded[..encoded.len() - 1];
        assert_eq!(
            parse_zcl_configure_reporting(truncated),
            Err(ApsZclError::TooShort)
        );
    }

    #[test]
    fn single_monotonic_aps_counter_and_zcl_tsn_across_host_and_shaper() {
        let cfg = ZigbeeHostConfig::new(0x1A62, COORD_IEEE, TEST_NWK_KEY, 15);
        let mut host = ZigbeeHost::new(cfg);
        host.register_group(0x1001, [0x2001, 0x2002]);

        // 1. Groupcast (uses shaper's alloc_zcl_tsn + alloc_aps_counter)
        host.command_light_on_off(0x2001, true, 0);
        host.command_light_on_off(0x2002, true, 1_000);
        // 2. Unicast (uses shaper's alloc_zcl_tsn + alloc_aps_counter)
        host.command_light_on_off(0x3001, true, 2_000);

        let frames = host.tick(100_000);
        assert_eq!(frames.len(), 2);

        let extract_aps_zcl = |raw: &[u8]| -> (u8, u8) {
            let sp = decode_spinel_frame(raw).unwrap();
            let mac = parse_frame(sp.payload).unwrap();
            let nwk = decrypt_nwk_frame(mac.payload, &TEST_NWK_KEY, None).unwrap();
            let (aps, aps_len) = ApsHeader::parse(&nwk.payload).unwrap();
            let (zcl, _) = ZclHeader::parse(&nwk.payload[aps_len..]).unwrap();
            (aps.aps_counter, zcl.tsn)
        };

        let (aps1, tsn1) = extract_aps_zcl(&frames[0]);
        let (aps2, tsn2) = extract_aps_zcl(&frames[1]);
        assert_ne!(aps1, aps2);
        assert_ne!(tsn1, tsn2);
        assert_eq!([aps1, aps2].into_iter().min().unwrap(), 1);
        assert_eq!([aps1, aps2].into_iter().max().unwrap(), 2);
        assert_eq!([tsn1, tsn2].into_iter().min().unwrap(), 1);
        assert_eq!([tsn1, tsn2].into_iter().max().unwrap(), 2);

        // 3. Transport-Key also shares the same monotonic APS counter -> gets 3!
        let tk_raw = host
            .build_transport_key_spinel(0x4001, DEVICE_IEEE, 1, &ZIGBEE_ALLIANCE_09_KEY)
            .unwrap();
        let tk_sp = decode_spinel_frame(&tk_raw).unwrap();
        let tk_mac = parse_frame(tk_sp.payload).unwrap();
        let (_, nwk_len) = NwkHeader::parse(tk_mac.payload).unwrap();
        let (tk_aps, _, _) =
            parse_transport_key_aps(&tk_mac.payload[nwk_len..], &ZIGBEE_ALLIANCE_09_KEY, None)
                .unwrap();
        assert_eq!(tk_aps.aps_counter, 3);
    }

    #[test]
    fn broadcast_token_bucket_handles_huge_elapsed_without_u32_truncation() {
        let mut bucket = BroadcastTokenBucket::new(1, 2);
        assert!(bucket.try_acquire(0));
        assert!(bucket.try_acquire(0));
        assert!(!bucket.try_acquire(0));

        // 1u64 << 32 would truncate to 0 under `as u32` without clamping!
        let huge_now = 1u64 << 32;
        assert_eq!(bucket.available_tokens(huge_now), 2);
        assert!(bucket.try_acquire(huge_now));
    }

    #[test]
    fn aes_mmo_hash_handles_8192_bytes_and_above_per_annex_b6() {
        // 8192 bytes -> bit_len = 65536 = 0x1_0000 (previously wrapped to 0 as u16!).
        let data_8192 = vec![0xA5u8; 8192];
        let hash_8192 = aes_mmo_hash(&data_8192);
        assert_ne!(hash_8192, aes_mmo_hash(&[]));

        // Verify against explicit Annex B.6 block-by-block padding for 8192 bytes:
        // 8192 data bytes + 0x80 + 9 zero bytes (8202 % 16 == 10) + 0x00010000u32 BE + [0, 0] = 8208 bytes.
        let mut expected_padded = data_8192.clone();
        expected_padded.push(0x80);
        expected_padded.extend_from_slice(&[0x00; 9]);
        expected_padded.extend_from_slice(&(65_536u32).to_be_bytes());
        expected_padded.extend_from_slice(&[0x00, 0x00]);
        assert_eq!(expected_padded.len(), 8208);

        let mut ref_hash = [0u8; 16];
        for block in expected_padded.as_chunks::<16>().0 {
            let aes = ieee802154_core::aes_ccm::Aes128::new(&ref_hash);
            let mut enc = *block;
            aes.encrypt_block(&mut enc);
            for i in 0..16 {
                ref_hash[i] = enc[i] ^ block[i];
            }
        }
        assert_eq!(hash_8192, ref_hash);

        // Also check 8200 bytes (crosses block boundary in the >= 0x1_0000 branch).
        let data_8200 = vec![0x5Au8; 8200];
        assert_ne!(aes_mmo_hash(&data_8200), hash_8192);
    }

    #[test]
    fn transport_key_parse_rejects_non_standard_nwk_key_type() {
        let cmd = TransportKeyCommand {
            network_key: TEST_NWK_KEY,
            key_seq_num: 0,
            dst_ieee: DEVICE_IEEE,
            src_ieee: COORD_IEEE,
        };
        let mut bytes = cmd.encode();
        bytes[1] = 0x04; // Not TRANSPORT_KEY_TYPE_STANDARD_NWK (0x01)
        assert_eq!(
            TransportKeyCommand::parse(&bytes),
            Err(ApsZclError::InvalidCommand(0x04))
        );
    }

    #[test]
    fn aps_header_parse_rejects_extended_header() {
        let hdr = ApsHeader::unicast_ha(1, 1, CLUSTER_ON_OFF, 0x22, true);
        let mut bytes = hdr.encode();
        bytes[0] |= 1 << 7; // Set extended_header bit
        assert_eq!(
            ApsHeader::parse(&bytes),
            Err(ApsZclError::UnsupportedExtendedHeader)
        );
    }

    #[test]
    fn multihop_nwk_frame_does_not_corrupt_originator_short_to_ieee_with_relay_ieee() {
        let cfg = ZigbeeHostConfig::new(0x1A62, COORD_IEEE, TEST_NWK_KEY, 15);
        let mut host = ZigbeeHost::new(cfg);

        let relay_short = 0x2222u16;
        let relay_ieee = 0xAAAA_BBBB_CCCC_2222u64;
        let origin_short = 0x5555u16;
        let origin_ieee = DEVICE_IEEE;

        // 1. Register origin's true IEEE via Device_annce (direct or relayed).
        let annce = DeviceAnnce {
            tsn: 1,
            nwk_addr: origin_short,
            ieee_addr: origin_ieee,
            capability: 0b0000_1110,
        };
        let mut zdo_aps =
            ApsHeader::zdo(ApsDeliveryMode::Broadcast, ZDO_DEVICE_ANNCE, 1, false).encode();
        zdo_aps.extend_from_slice(&annce.encode());
        let annce_rx = wrap_device_spinel_data(
            0x1A62,
            origin_short,
            origin_ieee,
            &TEST_NWK_KEY,
            1,
            NwkFrameType::Data,
            &zdo_aps,
        );
        assert!(host.handle_spinel_rx(&annce_rx, 1_000).is_ok());

        // 2. Multi-hop frame: MAC src = relay_short (0x2222), NWK aux.source_ieee = relay_ieee,
        //    NWK header src_addr = origin_short (0x5555), NWK header src_ieee = None.
        let mut rep_aps = ApsHeader::unicast_ha(1, 1, CLUSTER_ON_OFF, 2, false).encode();
        rep_aps.extend_from_slice(&build_zcl_report_attributes(
            2,
            &[AttributeReport {
                attr_id: 0x0000,
                value: ZclValue::Bool(true),
            }],
        ));
        let nwk_hdr = NwkHeader {
            frame_ctrl: NwkFrameControl::data_secured(),
            dst_addr: COORDINATOR_SHORT_ADDR,
            src_addr: origin_short,
            radius: 10,
            seq_num: 2,
            dst_ieee: None,
            src_ieee: None,
            multicast_ctrl: None,
            source_route: None,
        };
        let aux = NwkAuxSecHeader::network_key(10, relay_ieee, 0);
        let enc_nwk = encrypt_nwk_frame(&nwk_hdr, &aux, &rep_aps, &TEST_NWK_KEY).unwrap();
        let relayed_sp = wrap_raw_nwk_spinel(0x1A62, relay_short, &enc_nwk);
        assert!(host.handle_spinel_rx(&relayed_sp, 2_000).is_ok());

        // 3. Origin later sends a direct frame with extended_nonce = false (no aux.source_ieee),
        //    relying on short_to_ieee[origin_short] == origin_ieee!
        //    If step 2 had overwritten short_to_ieee[origin_short] with relay_ieee, CCM* decrypt fails!
        let direct_hdr = NwkHeader {
            frame_ctrl: NwkFrameControl::data_secured(),
            dst_addr: COORDINATOR_SHORT_ADDR,
            src_addr: origin_short,
            radius: 10,
            seq_num: 3,
            dst_ieee: None,
            src_ieee: None,
            multicast_ctrl: None,
            source_route: None,
        };
        let direct_aux = NwkAuxSecHeader {
            key_type: ZigbeeKeyType::NetworkKey,
            extended_nonce: false,
            sec_ctrl_upper: 0,
            frame_counter: 20,
            source_ieee: None,
            key_seq_num: Some(0),
        };
        // Build wire bytes with extended_nonce = false and CCM* nonce using origin_ieee.
        let hdr_bytes = direct_hdr.encode();
        let aux_wire = direct_aux.encode_wire();
        let aux_crypto = direct_aux.encode_crypto();
        let mut aad = Vec::new();
        aad.extend_from_slice(&hdr_bytes);
        aad.extend_from_slice(&aux_crypto);
        let nonce = build_zigbee_nonce(origin_ieee, 20, direct_aux.sec_ctrl_crypto());
        let mut ct = rep_aps.clone();
        let mut mic = [0u8; 4];
        ieee802154_core::aes_ccm::ccm_star_encrypt(
            &TEST_NWK_KEY,
            &nonce,
            &aad,
            &mut ct,
            ieee802154_core::aes_ccm::SecurityLevel::EncMic32,
            &mut mic,
        )
        .unwrap();
        let mut direct_nwk = Vec::new();
        direct_nwk.extend_from_slice(&hdr_bytes);
        direct_nwk.extend_from_slice(&aux_wire);
        direct_nwk.extend_from_slice(&ct);
        direct_nwk.extend_from_slice(&mic);

        let direct_sp = wrap_raw_nwk_spinel(0x1A62, origin_short, &direct_nwk);
        assert!(
            host.handle_spinel_rx(&direct_sp, 3_000).is_ok(),
            "origin_short's IEEE mapping must not be overwritten by relay_ieee"
        );
    }

    #[test]
    fn coalescer_resets_window_when_last_pending_command_is_cancelled() {
        let mut shaper = StormShaper::new(StormShaperConfig::default()); // 100 ms window
        shaper.register_group(0x1001, [0x2001, 0x2002]);
        shaper.update_light_state(0x3001, false);

        // t = 0: enqueue ON for 0x3001 (starts window at 0), then cancel it at t = 10 ms.
        assert!(shaper.enqueue_light_on_off(0x3001, true, 0));
        assert!(!shaper.enqueue_light_on_off(0x3001, false, 10_000));

        // t = 95 ms: enqueue 0x2001 OFF. Because the window was reset when pending_on_off emptied,
        // the new window MUST start at 95 ms (not expire prematurely at 100 ms!).
        assert!(shaper.enqueue_light_on_off(0x2001, false, 95_000));
        assert!(
            shaper.tick(100_000).is_empty(),
            "coalescer must not flush prematurely using stale window start"
        );

        // t = 120 ms: enqueue 0x2002 OFF inside the fresh [95 ms, 195 ms] window -> coalesces!
        assert!(shaper.enqueue_light_on_off(0x2002, false, 120_000));
        let out = shaper.tick(195_000);
        assert_eq!(
            out,
            vec![ScheduledTx::GroupcastOnOff {
                group_id: 0x1001,
                on: false,
            }]
        );
    }

    #[test]
    fn cluster_specific_zcl_parsers_reject_global_frame_type() {
        // Global command 0x00 (ReadAttributes) must NOT parse as OnOff::Off or Groups::AddGroup.
        let mut global_00 = ZclHeader::global_cmd(1, 0x00).encode();
        global_00.extend_from_slice(&[0x01, 0x00, 0x00]); // extra bytes matching AddGroup min len
        assert_eq!(
            parse_zcl_on_off(&global_00),
            Err(ApsZclError::InvalidFrameControl)
        );
        assert_eq!(
            parse_zcl_add_group(&global_00),
            Err(ApsZclError::InvalidFrameControl)
        );

        // Global command 0x04 (WriteAttributesResponse) must NOT parse as MoveToLevelWithOnOff.
        let mut global_04 = ZclHeader::global_cmd(2, 0x04).encode();
        global_04.extend_from_slice(&[0x80, 0x0A, 0x00]);
        assert_eq!(
            parse_zcl_move_to_level_with_on_off(&global_04),
            Err(ApsZclError::InvalidFrameControl)
        );
    }

    #[test]
    fn cached_zigbee_alliance_09_ktk_matches_derive_key_transport_key() {
        let derived_ktk = crate::aps_zcl::derive_key_transport_key(&ZIGBEE_ALLIANCE_09_KEY);
        let derived_klk = crate::aps_zcl::derive_key_load_key(&ZIGBEE_ALLIANCE_09_KEY);
        assert_eq!(
            *zigbee_alliance_09_key_transport_key(),
            derived_ktk,
            "KTK mismatch: expected {:02X?}",
            derived_ktk
        );
        assert_eq!(
            *zigbee_alliance_09_key_load_key(),
            derived_klk,
            "KLK mismatch: expected {:02X?}",
            derived_klk
        );
    }

    #[test]
    fn streaming_aes_mmo_hash_matches_reference_across_block_boundaries() {
        fn ref_aes_mmo_hash(data: &[u8]) -> [u8; 16] {
            let bit_len = (data.len() as u64) * 8;
            let mut padded = Vec::with_capacity(data.len() + 22);
            padded.extend_from_slice(data);
            padded.push(0x80);
            if bit_len < 0x1_0000 {
                while padded.len() % 16 != 14 {
                    padded.push(0x00);
                }
                padded.extend_from_slice(&(bit_len as u16).to_be_bytes());
            } else {
                while padded.len() % 16 != 10 {
                    padded.push(0x00);
                }
                padded.extend_from_slice(&(bit_len as u32).to_be_bytes());
                padded.extend_from_slice(&[0x00, 0x00]);
            }
            let mut hash = [0u8; 16];
            for block in padded.as_chunks::<16>().0 {
                let aes = ieee802154_core::aes_ccm::Aes128::new(&hash);
                let mut enc = *block;
                aes.encrypt_block(&mut enc);
                for i in 0..16 {
                    hash[i] = enc[i] ^ block[i];
                }
            }
            hash
        }

        for len in [
            0usize, 1, 13, 14, 15, 16, 17, 32, 8191, 8192, 8201, 8202, 8208,
        ] {
            let data: Vec<u8> = (0..len)
                .map(|i| (i.wrapping_mul(37) & 0xFF) as u8)
                .collect();
            assert_eq!(
                aes_mmo_hash(&data),
                ref_aes_mmo_hash(&data),
                "mismatch at length {len}"
            );
        }
    }

    #[test]
    fn compact_unicast_nonce_saves_eight_bytes_and_decrypts_cleanly() {
        // 1. Default config (compact_unicast_nonce = false): emits 14-byte NWK aux header.
        let cfg_std = ZigbeeHostConfig::new(0x1A62, COORD_IEEE, TEST_NWK_KEY, 15);
        assert!(!cfg_std.compact_unicast_nonce);
        let mut host_std = ZigbeeHost::new(cfg_std);

        // 2. Compact config (compact_unicast_nonce = true): emits 6-byte NWK aux header
        //    once the destination's IEEE address is known.
        let mut cfg_cmp = ZigbeeHostConfig::new(0x1A62, COORD_IEEE, TEST_NWK_KEY, 15);
        cfg_cmp.compact_unicast_nonce = true;
        let mut host_cmp = ZigbeeHost::new(cfg_cmp);

        // Register 0x5555's IEEE via Device_annce on both hosts.
        let annce = DeviceAnnce {
            tsn: 1,
            nwk_addr: 0x5555,
            ieee_addr: DEVICE_IEEE,
            capability: 0b0000_1110,
        };
        let mut zdo_aps =
            ApsHeader::zdo(ApsDeliveryMode::Broadcast, ZDO_DEVICE_ANNCE, 1, false).encode();
        zdo_aps.extend_from_slice(&annce.encode());
        let annce_rx = wrap_device_spinel_data(
            0x1A62,
            0x5555,
            DEVICE_IEEE,
            &TEST_NWK_KEY,
            1,
            NwkFrameType::Data,
            &zdo_aps,
        );
        host_std.handle_spinel_rx(&annce_rx, 1_000).unwrap();
        host_cmp.handle_spinel_rx(&annce_rx, 1_000).unwrap();

        // First unicast after Device_annce MUST still carry extended_nonce = true so 0x5555
        // learns the coordinator's EUI-64 before compact nonces are enabled.
        host_std.command_light_on_off(0x5555, true, 10_000);
        host_cmp.command_light_on_off(0x5555, true, 10_000);
        let std_first = host_std.tick(120_000);
        let cmp_first = host_cmp.tick(120_000);
        assert_eq!(std_first.len(), 1);
        assert_eq!(cmp_first.len(), 1);
        let cmp_first_mac =
            parse_frame(decode_spinel_frame(&cmp_first[0]).unwrap().payload).unwrap();
        let dec_first = decrypt_nwk_frame(cmp_first_mac.payload, &TEST_NWK_KEY, None).unwrap();
        assert!(dec_first.aux_sec.unwrap().extended_nonce);
        assert!(host_cmp.is_established_next_hop(0x5555));

        // Second unicast to 0x5555 on host_cmp now uses compact 6-byte NWK aux header!
        host_std.command_light_on_off(0x5555, false, 130_000);
        host_cmp.command_light_on_off(0x5555, false, 130_000);
        let std_frames = host_std.tick(140_000);
        let cmp_frames = host_cmp.tick(140_000);
        assert_eq!(std_frames.len(), 1);
        assert_eq!(cmp_frames.len(), 1);

        let std_mac = parse_frame(decode_spinel_frame(&std_frames[0]).unwrap().payload).unwrap();
        let cmp_mac = parse_frame(decode_spinel_frame(&cmp_frames[0]).unwrap().payload).unwrap();

        // Compact frame saves exactly 8 bytes on the wire (256 us RF airtime)!
        assert_eq!(cmp_mac.payload.len() + 8, std_mac.payload.len());

        // Receiver decrypts compact frame cleanly using coordinator's IEEE address as fallback.
        let dec_std = decrypt_nwk_frame(std_mac.payload, &TEST_NWK_KEY, None).unwrap();
        let dec_cmp = decrypt_nwk_frame(cmp_mac.payload, &TEST_NWK_KEY, Some(COORD_IEEE)).unwrap();
        assert!(dec_std.aux_sec.unwrap().extended_nonce);
        assert!(!dec_cmp.aux_sec.unwrap().extended_nonce);
        assert_eq!(dec_cmp.aux_sec.unwrap().source_ieee, None);
        assert_eq!(dec_cmp.payload, dec_std.payload);

        // Unknown device (not in short_to_ieee) still uses full 14-byte extended nonce.
        host_cmp.command_light_on_off(0x6666, true, 200_000);
        let unk_frames = host_cmp.tick(310_000);
        assert_eq!(unk_frames.len(), 1);
        let unk_mac = parse_frame(decode_spinel_frame(&unk_frames[0]).unwrap().payload).unwrap();
        let dec_unk = decrypt_nwk_frame(unk_mac.payload, &TEST_NWK_KEY, None).unwrap();
        assert!(dec_unk.aux_sec.unwrap().extended_nonce);
        assert_eq!(dec_unk.aux_sec.unwrap().source_ieee, Some(COORD_IEEE));
    }

    #[test]
    fn storm_shaper_group_reregister_cleans_stale_reverse_index() {
        let mut shaper = StormShaper::new(StormShaperConfig::default());
        shaper.register_group(0x1001, [0x2001, 0x2002, 0x2003]);
        // Re-register group 0x1001 without 0x2001 and 0x2002, replacing with 0x2004/0x2005.
        shaper.register_group(0x1001, [0x2004, 0x2005]);

        // Commanding old members 0x2001 + 0x2002 must NOT coalesce into 0x1001!
        assert!(shaper.enqueue_light_on_off(0x2001, false, 0));
        assert!(shaper.enqueue_light_on_off(0x2002, false, 1_000));
        let out = shaper.tick(100_000);
        assert_eq!(shaper.stats().coalesced_groupcasts, 0);
        assert_eq!(out.len(), 1); // 1 paced unicast emitted; second waits 20ms pacing
        assert!(matches!(out[0], ScheduledTx::Unicast(_)));

        // Commanding new members 0x2004 + 0x2005 DOES coalesce into 0x1001!
        assert!(shaper.enqueue_light_on_off(0x2004, true, 200_000));
        assert!(shaper.enqueue_light_on_off(0x2005, true, 201_000));
        let out2 = shaper.tick(300_000);
        assert!(out2.iter().any(|t| {
            matches!(
                t,
                ScheduledTx::GroupcastOnOff {
                    group_id: 0x1001,
                    on: true
                }
            )
        }));
    }

    #[test]
    fn zero_alloc_nwk_into_and_source_route_borrowed_relays_match_wire_format() {
        let aes = ieee802154_core::aes_ccm::Aes128::new(&TEST_NWK_KEY);
        let hdr = NwkHeader {
            frame_ctrl: NwkFrameControl::data_secured(),
            dst_addr: 0x4567,
            src_addr: COORDINATOR_SHORT_ADDR,
            radius: 30,
            seq_num: 12,
            dst_ieee: None,
            src_ieee: None,
            multicast_ctrl: None,
            source_route: Some(SourceRouteSubframe {
                relay_index: 1,
                relays: vec![0x1000, 0x2000],
            }),
        };
        let aux = NwkAuxSecHeader::network_key(77, COORD_IEEE, 0);
        let plaintext = b"aps-payload-for-source-routed-unicast";

        let expected = encrypt_nwk_frame(&hdr, &aux, plaintext, &TEST_NWK_KEY).unwrap();
        let with_cipher = encrypt_nwk_frame_with_cipher(&hdr, &aux, plaintext, &aes).unwrap();
        assert_eq!(with_cipher, expected);

        let mut stack_out = [0u8; MAX_PSDU_LEN];
        let stack_len =
            encrypt_nwk_frame_into(&hdr, &aux, plaintext, &aes, &mut stack_out).unwrap();
        assert_eq!(&stack_out[..stack_len], expected.as_slice());

        let mut dec_buf = [0u8; MAX_PSDU_LEN];
        let (dec_hdr, dec_aux, dec_len) =
            decrypt_nwk_frame_into(&stack_out[..stack_len], &aes, None, &mut dec_buf).unwrap();
        assert_eq!(dec_hdr.source_route, hdr.source_route);
        assert_eq!(dec_aux, Some(aux));
        assert_eq!(&dec_buf[..dec_len], plaintext);
    }

    #[test]
    fn small_group_list_inline_heap_spill_and_removal() {
        use crate::storm_shaper::SmallGroupList;

        assert!(std::mem::size_of::<SmallGroupList>() <= 16);

        let mut list = SmallGroupList::default();
        assert!(list.is_empty());
        assert_eq!(list.as_slice(), &[]);

        // Up to 4 elements remain inline with zero heap allocation.
        for gid in [0x1001, 0x1002, 0x1003, 0x1004] {
            list.push(gid);
        }
        assert!(matches!(list, SmallGroupList::Inline { len: 4, .. }));
        assert_eq!(list.as_slice(), &[0x1001, 0x1002, 0x1003, 0x1004]);

        // 5th element spills to Heap.
        list.push(0x1005);
        assert!(matches!(list, SmallGroupList::Heap(_)));
        assert_eq!(list.as_slice(), &[0x1001, 0x1002, 0x1003, 0x1004, 0x1005]);

        // 6th element stays on Heap.
        list.push(0x1006);
        assert!(matches!(list, SmallGroupList::Heap(_)));
        assert_eq!(
            list.as_slice(),
            &[0x1001, 0x1002, 0x1003, 0x1004, 0x1005, 0x1006]
        );

        // Removing 1 element keeps 5 on Heap.
        list.retain_not(0x1003);
        assert!(matches!(list, SmallGroupList::Heap(_)));
        assert_eq!(list.as_slice(), &[0x1001, 0x1002, 0x1004, 0x1005, 0x1006]);

        // Removing another shrinks back to Inline (len == 4).
        list.retain_not(0x1001);
        assert!(matches!(list, SmallGroupList::Inline { len: 4, .. }));
        assert_eq!(list.as_slice(), &[0x1002, 0x1004, 0x1005, 0x1006]);

        // Removing remaining elements empties the inline list.
        for gid in [0x1002, 0x1004, 0x1005, 0x1006] {
            list.retain_not(gid);
        }
        assert!(list.is_empty());
        assert_eq!(list.as_slice(), &[]);
    }

    #[test]
    fn storm_shaper_full_group_fast_path_and_partial_two_pointer_coalescing() {
        let mut shaper = StormShaper::new(StormShaperConfig::default());
        // Group A (0x1001): 4 bulbs; Group B (0x1002): 3 bulbs.
        shaper.register_group(0x1001, [0x2004, 0x2002, 0x2001, 0x2003, 0x2002]);
        shaper.register_group(0x1002, [0x3003, 0x3001, 0x3002]);

        // 1. O(1) full-group fast path: all 4 members of 0x1001 targeted ON.
        for addr in [0x2003, 0x2001, 0x2004, 0x2002] {
            assert!(shaper.enqueue_light_on_off(addr, true, 0));
        }
        let out = shaper.tick(100_000);
        assert_eq!(
            out,
            vec![ScheduledTx::GroupcastOnOff {
                group_id: 0x1001,
                on: true
            }]
        );
        assert_eq!(shaper.queued_unicast_count(), 0);
        assert_eq!(shaper.stats().coalesced_groupcasts, 1);
        assert_eq!(shaper.stats().coalesced_commands_saved, 3);

        // 2. Partial group safety check: 0x3001 & 0x3002 targeted OFF, 0x3003 is UNKNOWN -> UNSAFE!
        //    Must NOT coalesce; falls back to deterministic sorted unicasts (0x3001 first, then 0x3002).
        assert!(shaper.enqueue_light_on_off(0x3002, false, 200_000));
        assert!(shaper.enqueue_light_on_off(0x3001, false, 201_000));
        let out2 = shaper.tick(300_000);
        assert_eq!(out2.len(), 1);
        match &out2[0] {
            ScheduledTx::Unicast(u) => assert_eq!(u.dst_addr, 0x3001),
            other => panic!("expected sorted unicast 0x3001, got {:?}", other),
        }
        let out2b = shaper.tick(320_000);
        assert_eq!(out2b.len(), 1);
        match &out2b[0] {
            ScheduledTx::Unicast(u) => assert_eq!(u.dst_addr, 0x3002),
            other => panic!("expected sorted unicast 0x3002, got {:?}", other),
        }
        assert_eq!(shaper.stats().coalesced_groupcasts, 1);

        // 3. Partial group + extra leftover bulbs (two-pointer safety check + two-pointer difference):
        //    Register 0x4001/0x4005 in a non-qualifying group 0x1003 (0x4009 unknown) so they enter
        //    the coalescing window alongside 0x3002/0x3001 and exercise two-pointer removal + sorting.
        shaper.register_group(0x1003, [0x4001, 0x4005, 0x4009]);
        shaper.update_light_state(0x3003, false);
        for addr in [0x4005, 0x3002, 0x4001, 0x3001] {
            assert!(shaper.enqueue_light_on_off(addr, false, 400_000));
        }
        let out3 = shaper.tick(500_000);
        // Should emit Groupcast 0x1002 OFF + first deterministic sorted leftover unicast (0x4001).
        assert_eq!(out3.len(), 2);
        assert_eq!(
            out3[0],
            ScheduledTx::GroupcastOnOff {
                group_id: 0x1002,
                on: false
            }
        );
        match &out3[1] {
            ScheduledTx::Unicast(u) => assert_eq!(u.dst_addr, 0x4001),
            other => panic!("expected sorted leftover unicast 0x4001, got {:?}", other),
        }
        let out3b = shaper.tick(520_000);
        assert_eq!(out3b.len(), 1);
        match &out3b[0] {
            ScheduledTx::Unicast(u) => assert_eq!(u.dst_addr, 0x4005),
            other => panic!("expected sorted leftover unicast 0x4005, got {:?}", other),
        }
        assert_eq!(shaper.stats().coalesced_groupcasts, 2);
    }

    #[test]
    fn storm_shaper_tick_into_reuses_buffer_across_ticks() {
        let mut shaper = StormShaper::new(StormShaperConfig::default());
        shaper.register_group(0x1001, [0x2001, 0x2002]);

        let mut buf: Vec<ScheduledTx> = Vec::with_capacity(8);
        let initial_ptr = buf.as_ptr();
        let initial_cap = buf.capacity();

        // First burst -> groupcast appended into `buf`.
        shaper.enqueue_light_on_off(0x2001, false, 0);
        shaper.enqueue_light_on_off(0x2002, false, 1_000);
        buf.clear();
        shaper.tick_into(100_000, &mut buf);
        assert_eq!(
            buf,
            vec![ScheduledTx::GroupcastOnOff {
                group_id: 0x1001,
                on: false
            }]
        );
        assert_eq!(buf.as_ptr(), initial_ptr);
        assert_eq!(buf.capacity(), initial_cap);

        // Second burst -> reuses the exact same backing allocation.
        shaper.enqueue_light_on_off(0x2001, true, 200_000);
        shaper.enqueue_light_on_off(0x2002, true, 201_000);
        buf.clear();
        shaper.tick_into(300_000, &mut buf);
        assert_eq!(
            buf,
            vec![ScheduledTx::GroupcastOnOff {
                group_id: 0x1001,
                on: true
            }]
        );
        assert_eq!(buf.as_ptr(), initial_ptr);
        assert_eq!(buf.capacity(), initial_cap);
    }

    fn build_beacon_request_spinel() -> Vec<u8> {
        let req_builder = FrameBuilder {
            fcf: FrameControl {
                frame_type: FrameType::MacCommand,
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
            seq_num: Some(1),
            dst_pan_id: Some(0xFFFF),
            dst_addr: Addr::Short(0xFFFF),
            src_pan_id: None,
            src_addr: Addr::None,
            aux_security: None,
            header_ies: &[],
            payload: &[MAC_CMD_BEACON_REQUEST],
        };
        let mut req_psdu = [0u8; MAX_PSDU_LEN];
        let req_len = build_frame(&req_builder, &mut req_psdu).unwrap();
        let req_sp = SpinelFrame {
            header: SpinelHeader::new(Iid::Zigbee, 0),
            cmd: SpinelCmd::PropValueIs,
            prop: Some(SpinelProp::StreamRaw),
            payload: &req_psdu[..req_len],
        };
        let mut req_raw = vec![0u8; req_len + 16];
        let sp_len = encode_spinel_frame(&req_sp, &mut req_raw).unwrap();
        req_raw.truncate(sp_len);
        req_raw
    }

    fn extract_beacon_assoc_permit(spinel_raw: &[u8]) -> bool {
        let sp = decode_spinel_frame(spinel_raw).unwrap();
        let mac = parse_frame(sp.payload).unwrap();
        assert_eq!(mac.prefix.fcf.frame_type, FrameType::Beacon);
        let superframe = u16::from_le_bytes([mac.payload[0], mac.payload[1]]);
        (superframe & (1 << 15)) != 0
    }

    #[test]
    fn permit_join_defaults_closed_opens_for_duration_and_auto_expires() {
        let cfg = ZigbeeHostConfig::new(0x1A62, COORD_IEEE, TEST_NWK_KEY, 15);
        let mut host = ZigbeeHost::new(cfg);
        let req = build_beacon_request_spinel();

        // 1. Default state is CLOSED (assoc_permit = 0).
        assert!(!host.is_permit_join_open(0));
        host.handle_spinel_rx(&req, 1_000).unwrap();
        let tx0 = host.tick(1_000);
        assert_eq!(tx0.len(), 1);
        assert!(!extract_beacon_assoc_permit(&tx0[0]));

        // 2. Open permit-join for 60 seconds starting at t = 10_000 us.
        host.permit_join(60, 10_000);
        assert!(host.is_permit_join_open(10_000));
        assert!(host.is_permit_join_open(60_009_999));
        host.handle_spinel_rx(&req, 30_000_000).unwrap();
        let tx1 = host.tick(30_000_000);
        assert_eq!(tx1.len(), 1);
        assert!(extract_beacon_assoc_permit(&tx1[0]));

        // 3. Auto-expires at t = 60_010_000 us (assoc_permit = 0 again).
        assert!(!host.is_permit_join_open(60_010_000));
        host.handle_spinel_rx(&req, 60_010_000).unwrap();
        let tx2 = host.tick(60_010_000);
        assert_eq!(tx2.len(), 1);
        assert!(!extract_beacon_assoc_permit(&tx2[0]));

        // 4. Duration = 255 opens indefinitely; duration = 0 closes immediately.
        host.permit_join(255, 70_000_000);
        assert!(host.is_permit_join_open(u64::MAX));
        host.permit_join(0, 80_000_000);
        assert!(!host.is_permit_join_open(80_000_000));
    }

    #[test]
    fn install_code_crc16_official_bdb_vector_mmo128_and_corruption_rejection() {
        // Official Zigbee BDB §10.1 / Smart Energy Install Code test vector:
        // 16-byte code: 83 FE D3 40 7A 93 97 23 A5 C6 39 B2 69 16 D5 05
        // CRC-16 (LE):  C3 B5  (0xB5C3)
        // MMO-128 key:  66 B6 90 09 81 E1 EE 3C A4 20 6B 6B 86 1C 02 BB
        let install_code_with_crc: [u8; 18] = [
            0x83, 0xFE, 0xD3, 0x40, 0x7A, 0x93, 0x97, 0x23, 0xA5, 0xC6, 0x39, 0xB2, 0x69, 0x16,
            0xD5, 0x05, 0xC3, 0xB5,
        ];
        let expected_key: [u8; 16] = [
            0x66, 0xB6, 0x90, 0x09, 0x81, 0xE1, 0xEE, 0x3C, 0xA4, 0x20, 0x6B, 0x6B, 0x86, 0x1C,
            0x02, 0xBB,
        ];

        assert_eq!(
            zigbee_install_code_crc16(&install_code_with_crc[..16]),
            0xB5C3
        );
        let derived = derive_install_code_link_key(&install_code_with_crc).unwrap();
        assert_eq!(derived, expected_key);

        // Verify all valid Zigbee BDB install code lengths (6, 8, 12, 16 bytes + 2B CRC).
        for code_len in [6usize, 8, 12, 16] {
            let mut buf = vec![0x42u8; code_len];
            let crc = zigbee_install_code_crc16(&buf);
            buf.extend_from_slice(&crc.to_le_bytes());
            assert!(derive_install_code_link_key(&buf).is_ok());
        }

        // Corrupted CRC -> InvalidInstallCodeCrc.
        let mut bad_crc = install_code_with_crc;
        bad_crc[17] ^= 0x01;
        assert_eq!(
            derive_install_code_link_key(&bad_crc),
            Err(ApsZclError::InvalidInstallCodeCrc)
        );

        // Corrupted payload bit -> InvalidInstallCodeCrc.
        let mut bad_body = install_code_with_crc;
        bad_body[0] ^= 0x80;
        assert_eq!(
            derive_install_code_link_key(&bad_body),
            Err(ApsZclError::InvalidInstallCodeCrc)
        );

        // Invalid lengths -> InvalidInstallCodeLength.
        for bad_len in [0usize, 7, 9, 12, 16, 20] {
            let buf = vec![0u8; bad_len];
            assert_eq!(
                derive_install_code_link_key(&buf),
                Err(ApsZclError::InvalidInstallCodeLength(bad_len))
            );
        }
    }

    #[test]
    fn full_tclk_exchange_request_transport_verify_confirm_key() {
        let cfg = ZigbeeHostConfig::new(0x1A62, COORD_IEEE, TEST_NWK_KEY, 15);
        // Verify Debug redacts network_key.
        let dbg_str = format!("{cfg:?}");
        assert!(dbg_str.contains("[REDACTED]"));
        assert!(!dbg_str.contains(&format!("{TEST_NWK_KEY:?}")));

        let mut host = ZigbeeHost::new(cfg);

        // Register official Zigbee BDB install code for the joining device.
        let install_code: [u8; 18] = [
            0x83, 0xFE, 0xD3, 0x40, 0x7A, 0x93, 0x97, 0x23, 0xA5, 0xC6, 0x39, 0xB2, 0x69, 0x16,
            0xD5, 0x05, 0xC3, 0xB5,
        ];
        let preconfigured_key = host
            .register_install_code(DEVICE_IEEE, &install_code)
            .unwrap();
        assert_eq!(host.device_link_key(DEVICE_IEEE), preconfigured_key);

        // 0. Request-Key WITHOUT a provisioned unique CSPRNG TCLK MUST fail with MissingPendingTclk
        //    (never deriving a device's TCLK from the shared network_key).
        let req_cmd = RequestKeyCommand::trust_center_link_key();
        let req_aps_1 = encrypt_aps_cmd_for_test(
            1,
            1,
            DEVICE_IEEE,
            true,
            &preconfigured_key,
            &req_cmd.encode(),
        );
        let unprovisioned_rx = wrap_device_spinel_data(
            0x1A62,
            0x5555,
            DEVICE_IEEE,
            &TEST_NWK_KEY,
            1,
            NwkFrameType::Data,
            &req_aps_1,
        );
        assert_eq!(
            host.handle_spinel_rx(&unprovisioned_rx, 500),
            Err(HostError::MissingPendingTclk(DEVICE_IEEE))
        );
        assert_eq!(host.device_link_key(DEVICE_IEEE), preconfigured_key);

        // Provision a caller-supplied unique CSPRNG-style TCLK for DEVICE_IEEE.
        let provisioned_tclk: [u8; 16] = [
            0x9A, 0x4E, 0xF1, 0x22, 0xC7, 0x83, 0x5B, 0x10, 0xE6, 0x39, 0x74, 0xA8, 0x0D, 0x61,
            0xBE, 0x55,
        ];
        host.register_pending_tclk(DEVICE_IEEE, provisioned_tclk);
        // Staging a pending TCLK MUST NOT clobber the active device_link_key yet.
        assert_eq!(host.device_link_key(DEVICE_IEEE), preconfigured_key);

        // 1. Device sends APS-encrypted Request-Key (key_type = 0x04 TrustCenterLinkKey) inside NWK-encrypted frame.
        let req_aps_2 = encrypt_aps_cmd_for_test(
            2,
            2,
            DEVICE_IEEE,
            true,
            &preconfigured_key,
            &req_cmd.encode(),
        );
        let req_rx = wrap_device_spinel_data(
            0x1A62,
            0x5555,
            DEVICE_IEEE,
            &TEST_NWK_KEY,
            2,
            NwkFrameType::Data,
            &req_aps_2,
        );
        assert_eq!(
            host.handle_spinel_rx(&req_rx, 1_000).unwrap(),
            HostEvent::TclkRequested {
                src_addr: 0x5555,
                device_ieee: DEVICE_IEEE,
            }
        );
        // Even after Transport-Key is queued, device_link_key MUST remain preconfigured_key until Verify-Key passes!
        assert_eq!(host.device_link_key(DEVICE_IEEE), preconfigured_key);

        // Coordinator emits NWK-encrypted + APS-encrypted Transport-Key (0x04 TCLK).
        let tk_frames = host.tick(1_000);
        assert_eq!(tk_frames.len(), 1);
        let tk_mac = parse_frame(decode_spinel_frame(&tk_frames[0]).unwrap().payload).unwrap();
        let tk_nwk = decrypt_nwk_frame(tk_mac.payload, &TEST_NWK_KEY, None).unwrap();
        let (_, _, tk_cmd) =
            parse_transport_link_key_aps(&tk_nwk.payload, &preconfigured_key, Some(COORD_IEEE))
                .unwrap();
        assert_eq!(tk_cmd.dst_ieee, DEVICE_IEEE);
        assert_eq!(tk_cmd.src_ieee, COORD_IEEE);
        let assigned_tclk = tk_cmd.link_key;
        assert_eq!(assigned_tclk, provisioned_tclk);
        assert_ne!(assigned_tclk, preconfigured_key);
        assert_ne!(assigned_tclk, ZIGBEE_ALLIANCE_09_KEY);

        // 2. Device sends Verify-Key with wrong hash -> TclkVerifyFailed + Confirm-Key(SECURITY_FAIL),
        //    and active device_link_key MUST STILL NOT be clobbered!
        let bad_verify = VerifyKeyCommand {
            key_type: REQUEST_KEY_TYPE_TC_LINK_KEY,
            src_ieee: DEVICE_IEEE,
            initiator_hash: [0xEE; 16],
        };
        let bad_aps = encrypt_aps_cmd_for_test(
            3,
            3,
            DEVICE_IEEE,
            true,
            &preconfigured_key,
            &bad_verify.encode(),
        );
        let bad_rx = wrap_device_spinel_data(
            0x1A62,
            0x5555,
            DEVICE_IEEE,
            &TEST_NWK_KEY,
            3,
            NwkFrameType::Data,
            &bad_aps,
        );
        assert_eq!(
            host.handle_spinel_rx(&bad_rx, 2_000).unwrap(),
            HostEvent::TclkVerifyFailed {
                device_ieee: DEVICE_IEEE,
            }
        );
        assert_eq!(host.device_link_key(DEVICE_IEEE), preconfigured_key);
        let bad_confirm_frames = host.tick(2_000);
        assert_eq!(bad_confirm_frames.len(), 1);
        let bad_mac =
            parse_frame(decode_spinel_frame(&bad_confirm_frames[0]).unwrap().payload).unwrap();
        let bad_nwk = decrypt_nwk_frame(bad_mac.payload, &TEST_NWK_KEY, None).unwrap();
        let (_, bad_aps_len) = ApsHeader::parse(&bad_nwk.payload).unwrap();
        let bad_confirm = ConfirmKeyCommand::parse(&bad_nwk.payload[bad_aps_len..]).unwrap();
        assert_eq!(bad_confirm.status, APS_STATUS_SECURITY_FAIL);
        assert_eq!(bad_confirm.dst_ieee, DEVICE_IEEE);

        // 3. Device sends Verify-Key with valid HMAC-AES-MMO(assigned_tclk, 0x03) -> TclkVerified + Confirm-Key(SUCCESS),
        //    and ONLY NOW is provisioned_tclk promoted to active device_link_key!
        let good_verify = VerifyKeyCommand::for_tclk(DEVICE_IEEE, &assigned_tclk);
        assert_eq!(
            good_verify.initiator_hash,
            derive_key_verify_hash(&assigned_tclk)
        );
        let good_aps = encrypt_aps_cmd_for_test(
            4,
            4,
            DEVICE_IEEE,
            true,
            &preconfigured_key,
            &good_verify.encode(),
        );
        let good_rx = wrap_device_spinel_data(
            0x1A62,
            0x5555,
            DEVICE_IEEE,
            &TEST_NWK_KEY,
            4,
            NwkFrameType::Data,
            &good_aps,
        );
        assert_eq!(
            host.handle_spinel_rx(&good_rx, 3_000).unwrap(),
            HostEvent::TclkVerified {
                device_ieee: DEVICE_IEEE,
            }
        );
        assert_eq!(host.device_link_key(DEVICE_IEEE), provisioned_tclk);
        let ok_confirm_frames = host.tick(3_000);
        assert_eq!(ok_confirm_frames.len(), 1);
        let ok_mac =
            parse_frame(decode_spinel_frame(&ok_confirm_frames[0]).unwrap().payload).unwrap();
        let ok_nwk = decrypt_nwk_frame(ok_mac.payload, &TEST_NWK_KEY, None).unwrap();
        let (_, ok_aps_len) = ApsHeader::parse(&ok_nwk.payload).unwrap();
        let ok_confirm = ConfirmKeyCommand::parse(&ok_nwk.payload[ok_aps_len..]).unwrap();
        assert_eq!(ok_confirm.status, APS_STATUS_SUCCESS);
        assert_eq!(ok_confirm.key_type, REQUEST_KEY_TYPE_TC_LINK_KEY);
        assert_eq!(ok_confirm.dst_ieee, DEVICE_IEEE);
    }

    #[test]
    fn update_device_router_mediated_join_and_nv_incoming_frame_counters() {
        let cfg = ZigbeeHostConfig::new(0x1A62, COORD_IEEE, TEST_NWK_KEY, 15);
        let mut host = ZigbeeHost::new(cfg);

        let router_short = 0x2222u16;
        let router_ieee = 0x0015_8D00_AAAA_2222u64;
        let child_short = 0x7777u16;
        let child_ieee = DEVICE_IEEE;

        let install_code: [u8; 18] = [
            0x83, 0xFE, 0xD3, 0x40, 0x7A, 0x93, 0x97, 0x23, 0xA5, 0xC6, 0x39, 0xB2, 0x69, 0x16,
            0xD5, 0x05, 0xC3, 0xB5,
        ];
        let child_key = host
            .register_install_code(child_ieee, &install_code)
            .unwrap();
        let router_tclk = [0xA5u8; 16];
        host.register_pending_tclk(router_ieee, router_tclk);
        let (ok, _) = host
            .handle_tclk_verify_key(
                router_short,
                &VerifyKeyCommand::for_tclk(router_ieee, &router_tclk),
            )
            .unwrap();
        assert!(ok);

        let upd = UpdateDeviceCommand {
            device_ieee: child_ieee,
            device_short: child_short,
            status: UpdateDeviceStatus::StandardUnsecuredJoin,
        };
        let upd_aps_closed =
            encrypt_aps_cmd_for_test(1, 1, router_ieee, false, &router_tclk, &upd.encode());
        let upd_aps_open =
            encrypt_aps_cmd_for_test(2, 2, router_ieee, false, &router_tclk, &upd.encode());

        // 1. While Permit-Join is CLOSED: Update-Device is reported, but NO network key is sent!
        let upd_rx_closed = wrap_device_spinel_data(
            0x1A62,
            router_short,
            router_ieee,
            &TEST_NWK_KEY,
            10,
            NwkFrameType::Data,
            &upd_aps_closed,
        );
        assert_eq!(
            host.handle_spinel_rx(&upd_rx_closed, 1_000).unwrap(),
            HostEvent::UpdateDevice(upd)
        );
        assert!(host.tick(1_000).is_empty());

        // 2. Open Permit-Join -> Update-Device triggers NWK-encrypted Transport-Key via router!
        host.permit_join(60, 2_000);
        let upd_rx_open = wrap_device_spinel_data(
            0x1A62,
            router_short,
            router_ieee,
            &TEST_NWK_KEY,
            11,
            NwkFrameType::Data,
            &upd_aps_open,
        );
        assert_eq!(
            host.handle_spinel_rx(&upd_rx_open, 3_000).unwrap(),
            HostEvent::UpdateDevice(upd)
        );
        let tk_frames = host.tick(3_000);
        assert_eq!(tk_frames.len(), 1);
        let tk_mac = parse_frame(decode_spinel_frame(&tk_frames[0]).unwrap().payload).unwrap();
        let tk_nwk = decrypt_nwk_frame(tk_mac.payload, &TEST_NWK_KEY, None).unwrap();
        assert_eq!(tk_nwk.header.dst_addr, router_short);
        // Router-mediated Transport-Key MUST be wrapped in APS Tunnel-Data (0x0E).
        let (outer_aps, outer_aps_len) = ApsHeader::parse(&tk_nwk.payload).unwrap();
        assert_eq!(outer_aps.frame_type, ApsFrameType::Command);
        assert!(!outer_aps.security);
        let tunnel = parse_aps_tunnel_data(&tk_nwk.payload[outer_aps_len..]).unwrap();
        assert_eq!(tunnel.dst_ieee, child_ieee);
        let (_, _, tk_cmd) =
            parse_transport_key_aps(&tunnel.inner_aps_frame, &child_key, Some(COORD_IEEE)).unwrap();
        assert_eq!(tk_cmd.network_key, TEST_NWK_KEY);
        assert_eq!(tk_cmd.dst_ieee, child_ieee);

        // 3. Export incoming_frame_counters -> restore into fresh ZigbeeHost after simulated restart.
        let exported = host.export_incoming_frame_counters();
        assert_eq!(exported, vec![(router_ieee, 11)]);

        let cfg2 = ZigbeeHostConfig::new(0x1A62, COORD_IEEE, TEST_NWK_KEY, 15);
        let mut restarted = ZigbeeHost::new(cfg2);
        restarted.restore_incoming_frame_counters(&exported);
        restarted.register_pending_tclk(router_ieee, router_tclk);
        let (ok, _) = restarted
            .handle_tclk_verify_key(
                router_short,
                &VerifyKeyCommand::for_tclk(router_ieee, &router_tclk),
            )
            .unwrap();
        assert!(ok);
        assert_eq!(restarted.export_incoming_frame_counters(), exported);

        // Replaying counter 11 on restarted host MUST fail with ReplayDetected!
        assert_eq!(
            restarted.handle_spinel_rx(&upd_rx_open, 4_000),
            Err(HostError::Nwk(NwkError::ReplayDetected))
        );
        // Fresh counter 12 succeeds.
        let upd_rx_12 = wrap_device_spinel_data(
            0x1A62,
            router_short,
            router_ieee,
            &TEST_NWK_KEY,
            12,
            NwkFrameType::Data,
            &upd_aps_open,
        );
        assert_eq!(
            restarted.handle_spinel_rx(&upd_rx_12, 5_000).unwrap(),
            HostEvent::UpdateDevice(upd)
        );
    }

    #[test]
    fn zdo_coordinator_server_auto_responses_node_desc_active_ep_match_desc() {
        let cfg = ZigbeeHostConfig::new(0x1A62, COORD_IEEE, TEST_NWK_KEY, 15);
        let mut host = ZigbeeHost::new(cfg);

        // 1. Node_Desc_req (0x0002) -> auto-replied with Node_Desc_rsp (0x8002, Z3.0 rev 22).
        let mut nd_aps =
            ApsHeader::zdo(ApsDeliveryMode::Unicast, ZDO_NODE_DESC_REQ, 1, false).encode();
        nd_aps.extend_from_slice(&build_node_desc_req(0x21, COORDINATOR_SHORT_ADDR));
        let nd_rx = wrap_device_spinel_data(
            0x1A62,
            0x5555,
            DEVICE_IEEE,
            &TEST_NWK_KEY,
            1,
            NwkFrameType::Data,
            &nd_aps,
        );
        assert_eq!(
            host.handle_spinel_rx(&nd_rx, 1_000).unwrap(),
            HostEvent::ZdoRequestReplied {
                src_addr: 0x5555,
                cluster_id: ZDO_NODE_DESC_REQ,
                tsn: 0x21,
            }
        );
        let nd_tx = host.tick(1_000);
        assert_eq!(nd_tx.len(), 1);
        let nd_mac = parse_frame(decode_spinel_frame(&nd_tx[0]).unwrap().payload).unwrap();
        let nd_nwk = decrypt_nwk_frame(nd_mac.payload, &TEST_NWK_KEY, None).unwrap();
        let (nd_rsp_aps, nd_rsp_len) = ApsHeader::parse(&nd_nwk.payload).unwrap();
        assert_eq!(nd_rsp_aps.profile_id, Some(PROFILE_ZDO));
        assert_eq!(nd_rsp_aps.cluster_id, Some(ZDO_NODE_DESC_RSP));
        let nd_rsp = NodeDescRsp::parse(&nd_nwk.payload[nd_rsp_len..]).unwrap();
        assert_eq!(nd_rsp.tsn, 0x21);
        assert_eq!(nd_rsp.status, ZDO_STATUS_SUCCESS);
        assert_eq!(nd_rsp.nwk_addr_of_interest, COORDINATOR_SHORT_ADDR);
        assert_eq!(nd_rsp.descriptor.logical_type(), 0); // Coordinator
        assert_eq!(nd_rsp.descriptor.stack_compliance_revision(), 22); // Zigbee 3.0
        assert_eq!(nd_rsp.descriptor.aps_flags_and_band, 0x40); // 2.4 GHz
        assert_eq!(nd_rsp.descriptor.mac_capability_flags, 0x8F);

        // 2. Active_EP_req (0x0005) -> auto-replied with Active_EP_rsp (0x8005, ep [1]).
        let mut aep_aps =
            ApsHeader::zdo(ApsDeliveryMode::Unicast, ZDO_ACTIVE_EP_REQ, 2, false).encode();
        aep_aps.extend_from_slice(&build_active_ep_req(0x22, COORDINATOR_SHORT_ADDR));
        let aep_rx = wrap_device_spinel_data(
            0x1A62,
            0x5555,
            DEVICE_IEEE,
            &TEST_NWK_KEY,
            2,
            NwkFrameType::Data,
            &aep_aps,
        );
        assert_eq!(
            host.handle_spinel_rx(&aep_rx, 2_000).unwrap(),
            HostEvent::ZdoRequestReplied {
                src_addr: 0x5555,
                cluster_id: ZDO_ACTIVE_EP_REQ,
                tsn: 0x22,
            }
        );
        let aep_tx = host.tick(2_000);
        assert_eq!(aep_tx.len(), 1);
        let aep_mac = parse_frame(decode_spinel_frame(&aep_tx[0]).unwrap().payload).unwrap();
        let aep_nwk = decrypt_nwk_frame(aep_mac.payload, &TEST_NWK_KEY, None).unwrap();
        let (aep_rsp_aps, aep_rsp_len) = ApsHeader::parse(&aep_nwk.payload).unwrap();
        assert_eq!(aep_rsp_aps.cluster_id, Some(ZDO_ACTIVE_EP_RSP));
        let aep_rsp = ActiveEpRsp::parse(&aep_nwk.payload[aep_rsp_len..]).unwrap();
        assert_eq!(aep_rsp.tsn, 0x22);
        assert_eq!(aep_rsp.status, ZDO_STATUS_SUCCESS);
        assert_eq!(aep_rsp.active_endpoints, vec![1]);

        // 3. Match_Desc_req (0x0006) -> auto-replied with Match_Desc_rsp (0x8006, ep [1] for HA).
        let md_req = MatchDescReq {
            tsn: 0x23,
            nwk_addr_of_interest: COORDINATOR_SHORT_ADDR,
            profile_id: PROFILE_HA,
            in_clusters: vec![CLUSTER_ON_OFF],
            out_clusters: vec![],
        };
        let mut md_aps =
            ApsHeader::zdo(ApsDeliveryMode::Unicast, ZDO_MATCH_DESC_REQ, 3, false).encode();
        md_aps.extend_from_slice(&md_req.encode());
        let md_rx = wrap_device_spinel_data(
            0x1A62,
            0x5555,
            DEVICE_IEEE,
            &TEST_NWK_KEY,
            3,
            NwkFrameType::Data,
            &md_aps,
        );
        assert_eq!(
            host.handle_spinel_rx(&md_rx, 3_000).unwrap(),
            HostEvent::ZdoRequestReplied {
                src_addr: 0x5555,
                cluster_id: ZDO_MATCH_DESC_REQ,
                tsn: 0x23,
            }
        );
        let md_tx = host.tick(3_000);
        assert_eq!(md_tx.len(), 1);
        let md_mac = parse_frame(decode_spinel_frame(&md_tx[0]).unwrap().payload).unwrap();
        let md_nwk = decrypt_nwk_frame(md_mac.payload, &TEST_NWK_KEY, None).unwrap();
        let (md_rsp_aps, md_rsp_len) = ApsHeader::parse(&md_nwk.payload).unwrap();
        assert_eq!(md_rsp_aps.cluster_id, Some(ZDO_MATCH_DESC_RSP));
        let md_rsp = MatchDescRsp::parse(&md_nwk.payload[md_rsp_len..]).unwrap();
        assert_eq!(md_rsp.tsn, 0x23);
        assert_eq!(md_rsp.status, ZDO_STATUS_SUCCESS);
        assert_eq!(md_rsp.match_list, vec![1]);
    }

    #[test]
    fn expanded_zcl_report_attributes_and_configure_reporting_data_types() {
        use crate::aps_zcl::{
            zcl_type_is_analog, zcl_type_width, ZCL_TYPE_CHAR_STRING, ZCL_TYPE_INT24,
            ZCL_TYPE_SINGLE_FLOAT, ZCL_TYPE_UINT24, ZCL_TYPE_UINT40, ZCL_TYPE_UINT48,
            ZCL_TYPE_UINT56, ZCL_TYPE_UINT64,
        };

        let reports = vec![
            AttributeReport {
                attr_id: 0x0001,
                value: ZclValue::Data8(0xAA),
            },
            AttributeReport {
                attr_id: 0x0002,
                value: ZclValue::Data16(0xBEEF),
            },
            AttributeReport {
                attr_id: 0x0003,
                value: ZclValue::Data32(0xDEAD_BEEF),
            },
            AttributeReport {
                attr_id: 0x0004,
                value: ZclValue::Bitmap8(0b1010_0101),
            },
            AttributeReport {
                attr_id: 0x0005,
                value: ZclValue::Bitmap16(0x1234),
            },
            AttributeReport {
                attr_id: 0x0006,
                value: ZclValue::Bitmap32(0x89AB_CDEF),
            },
            AttributeReport {
                attr_id: 0x0007,
                value: ZclValue::Enum8(0x03),
            },
            AttributeReport {
                attr_id: 0x0008,
                value: ZclValue::Enum16(0x0102),
            },
            AttributeReport {
                attr_id: 0x0009,
                value: ZclValue::Uint24(0x00AB_CDEF),
            },
            AttributeReport {
                attr_id: 0x000A,
                value: ZclValue::Uint40(0x0000_0012_3456_789A),
            },
            AttributeReport {
                attr_id: 0x000B,
                value: ZclValue::Uint48(0x0000_1234_5678_9ABC),
            },
            AttributeReport {
                attr_id: 0x000C,
                value: ZclValue::Uint56(0x0012_3456_789A_BCDE),
            },
            AttributeReport {
                attr_id: 0x000D,
                value: ZclValue::Uint64(0xFEDC_BA98_7654_3210),
            },
            AttributeReport {
                attr_id: 0x000E,
                value: ZclValue::Int24(-123_456),
            },
            AttributeReport {
                attr_id: 0x000F,
                value: ZclValue::Int64(-9_876_543_210),
            },
            AttributeReport {
                attr_id: 0x0010,
                value: ZclValue::SingleFloat(23.75),
            },
            AttributeReport {
                attr_id: 0x0011,
                value: ZclValue::CharString(b"IKEA of Sweden".to_vec()),
            },
            AttributeReport {
                attr_id: 0x0012,
                value: ZclValue::OctetString(vec![0x01, 0x02, 0xFE, 0xFF]),
            },
            AttributeReport {
                attr_id: 0x0013,
                value: ZclValue::IeeeAddr(DEVICE_IEEE),
            },
        ];

        let encoded = build_zcl_report_attributes(0x33, &reports);
        let (hdr, parsed) = parse_zcl_report_attributes(&encoded).unwrap();
        assert_eq!(hdr.tsn, 0x33);
        assert_eq!(parsed, reports);

        // Verify ZCL 0xFF invalid/null string sentinel parses cleanly as empty Vec.
        let mut null_str_frame = ZclHeader {
            frame_type: ZclFrameType::Global,
            manufacturer_code: None,
            direction: ZclDirection::ServerToClient,
            disable_default_response: true,
            tsn: 0x34,
            cmd_id: ZCL_CMD_REPORT_ATTRIBUTES,
        }
        .encode();
        null_str_frame.extend_from_slice(&[0x05, 0x00, ZCL_TYPE_CHAR_STRING, 0xFF]);
        let (_, null_parsed) = parse_zcl_report_attributes(&null_str_frame).unwrap();
        assert_eq!(
            null_parsed,
            vec![AttributeReport {
                attr_id: 0x0005,
                value: ZclValue::CharString(Vec::new()),
            }]
        );

        // Verify ConfigureReporting analog flags & widths for Uint24..Uint64, Int24, SingleFloat.
        for (ty, width) in [
            (ZCL_TYPE_UINT24, 3usize),
            (ZCL_TYPE_UINT40, 5),
            (ZCL_TYPE_UINT48, 6),
            (ZCL_TYPE_UINT56, 7),
            (ZCL_TYPE_UINT64, 8),
            (ZCL_TYPE_INT24, 3),
            (ZCL_TYPE_SINGLE_FLOAT, 4),
        ] {
            assert!(zcl_type_is_analog(ty), "expected type 0x{ty:02X} analog");
            assert_eq!(zcl_type_width(ty), Some(width));
            let cfg = ReportingConfig::disable(0x0000, ty);
            assert_eq!(cfg.reportable_change.len(), width);
            let wire = build_zcl_configure_reporting(1, std::slice::from_ref(&cfg));
            let (_, parsed_cfg) = parse_zcl_configure_reporting(&wire).unwrap();
            assert_eq!(parsed_cfg, vec![cfg]);
        }
    }

    #[test]
    fn try_encode_into_returns_buffer_too_small_without_panicking() {
        // 1. NwkHeader: minimal 8-byte header & full 31-byte header with IEEE/multicast/source-route
        let nwk_min = NwkHeader {
            frame_ctrl: NwkFrameControl::data_secured(),
            dst_addr: 0x1234,
            src_addr: 0x0000,
            radius: 30,
            seq_num: 1,
            dst_ieee: None,
            src_ieee: None,
            multicast_ctrl: None,
            source_route: None,
        };
        assert_eq!(nwk_min.encoded_len(), 8);
        let mut buf7 = [0u8; 7];
        assert_eq!(
            nwk_min.try_encode_into(&mut buf7),
            Err(NwkError::BufferTooSmall)
        );
        let mut buf8 = [0u8; 8];
        assert_eq!(nwk_min.try_encode_into(&mut buf8), Ok(8));
        assert_eq!(buf8.as_slice(), nwk_min.encode().as_slice());

        let nwk_full = NwkHeader {
            frame_ctrl: NwkFrameControl::data_secured(),
            dst_addr: 0x1234,
            src_addr: 0x0000,
            radius: 15,
            seq_num: 2,
            dst_ieee: Some(DEVICE_IEEE),
            src_ieee: Some(COORD_IEEE),
            multicast_ctrl: Some(0x03),
            source_route: Some(SourceRouteSubframe {
                relay_index: 1,
                relays: vec![0x1000, 0x2000],
            }),
        };
        assert_eq!(nwk_full.encoded_len(), 31);
        let mut buf30 = [0u8; 30];
        assert_eq!(
            nwk_full.try_encode_into(&mut buf30),
            Err(NwkError::BufferTooSmall)
        );
        let mut buf31 = [0u8; 31];
        assert_eq!(nwk_full.try_encode_into(&mut buf31), Ok(31));
        assert_eq!(buf31.as_slice(), nwk_full.encode().as_slice());

        // 2. NwkAuxSecHeader: 14-byte extended network key, 6-byte compact, 5-byte data key
        let aux_full = NwkAuxSecHeader::network_key(42, COORD_IEEE, 0);
        assert_eq!(aux_full.encoded_len(), 14);
        let mut buf13 = [0u8; 13];
        assert_eq!(
            aux_full.try_encode_into(aux_full.sec_ctrl_wire(), &mut buf13),
            Err(NwkError::BufferTooSmall)
        );
        let mut buf14 = [0u8; 14];
        assert_eq!(
            aux_full.try_encode_into(aux_full.sec_ctrl_wire(), &mut buf14),
            Ok(14)
        );
        assert_eq!(buf14.as_slice(), aux_full.encode_wire().as_slice());

        let aux_compact = NwkAuxSecHeader::network_key_compact(42, COORD_IEEE, 0);
        assert_eq!(aux_compact.encoded_len(), 6);
        let mut buf5 = [0u8; 5];
        assert_eq!(
            aux_compact.try_encode_into(aux_compact.sec_ctrl_wire(), &mut buf5),
            Err(NwkError::BufferTooSmall)
        );
        let mut buf6 = [0u8; 6];
        assert_eq!(
            aux_compact.try_encode_into(aux_compact.sec_ctrl_wire(), &mut buf6),
            Ok(6)
        );
        assert_eq!(buf6.as_slice(), aux_compact.encode_wire().as_slice());

        let aux_min = NwkAuxSecHeader {
            key_type: ZigbeeKeyType::DataKey,
            extended_nonce: false,
            sec_ctrl_upper: 0,
            frame_counter: 99,
            source_ieee: None,
            key_seq_num: None,
        };
        assert_eq!(aux_min.encoded_len(), 5);
        let mut buf4 = [0u8; 4];
        assert_eq!(
            aux_min.try_encode_into(aux_min.sec_ctrl_wire(), &mut buf4),
            Err(NwkError::BufferTooSmall)
        );
        assert_eq!(
            aux_min.try_encode_into(aux_min.sec_ctrl_wire(), &mut buf5),
            Ok(5)
        );
        assert_eq!(buf5.as_slice(), aux_min.encode_wire().as_slice());

        // 3. ApsHeader: 9-byte Groupcast on an 8-byte buffer, 8-byte Unicast, 2-byte Command
        let aps_group = ApsHeader::groupcast_ha(0x1001, 1, CLUSTER_ON_OFF, 0x22);
        assert_eq!(aps_group.encoded_len(), 9);
        assert_eq!(
            aps_group.try_encode_into(&mut buf8),
            Err(ApsZclError::BufferTooSmall)
        );
        let mut buf9 = [0u8; 9];
        assert_eq!(aps_group.try_encode_into(&mut buf9), Ok(9));
        assert_eq!(buf9.as_slice(), aps_group.encode().as_slice());

        let aps_unicast = ApsHeader::unicast_ha(1, 1, CLUSTER_ON_OFF, 0x33, true);
        assert_eq!(aps_unicast.encoded_len(), 8);
        assert_eq!(
            aps_unicast.try_encode_into(&mut buf7),
            Err(ApsZclError::BufferTooSmall)
        );
        assert_eq!(aps_unicast.try_encode_into(&mut buf8), Ok(8));
        assert_eq!(buf8.as_slice(), aps_unicast.encode().as_slice());

        let aps_cmd = ApsHeader::command(0x44, true, false);
        assert_eq!(aps_cmd.encoded_len(), 2);
        let mut buf1 = [0u8; 1];
        assert_eq!(
            aps_cmd.try_encode_into(&mut buf1),
            Err(ApsZclError::BufferTooSmall)
        );
        let mut buf2 = [0u8; 2];
        assert_eq!(aps_cmd.try_encode_into(&mut buf2), Ok(2));
        assert_eq!(buf2.as_slice(), aps_cmd.encode().as_slice());

        // 4. ZclHeader: 3-byte standard and 5-byte manufacturer-specific
        let zcl_std = ZclHeader::cluster_cmd(7, OnOffCmd::Off as u8);
        assert_eq!(zcl_std.encoded_len(), 3);
        assert_eq!(
            zcl_std.try_encode_into(&mut buf2),
            Err(ApsZclError::BufferTooSmall)
        );
        let mut buf3 = [0u8; 3];
        assert_eq!(zcl_std.try_encode_into(&mut buf3), Ok(3));
        assert_eq!(buf3.as_slice(), zcl_std.encode().as_slice());

        let mut zcl_mfr = ZclHeader::cluster_cmd(8, 0x01);
        zcl_mfr.manufacturer_code = Some(0x117C);
        assert_eq!(zcl_mfr.encoded_len(), 5);
        assert_eq!(
            zcl_mfr.try_encode_into(&mut buf4),
            Err(ApsZclError::BufferTooSmall)
        );
        assert_eq!(zcl_mfr.try_encode_into(&mut buf5), Ok(5));
        assert_eq!(buf5.as_slice(), zcl_mfr.encode().as_slice());
    }

    #[test]
    fn public_errors_implement_display_and_std_error() {
        use std::error::Error as StdError;

        let nwk_err: &dyn StdError = &NwkError::BufferTooSmall;
        assert!(!nwk_err.to_string().is_empty());
        assert!(nwk_err.source().is_none());

        let aps_buf_err = ApsZclError::BufferTooSmall;
        assert!(!aps_buf_err.to_string().is_empty());
        assert!(StdError::source(&aps_buf_err).is_none());

        let aps_nwk_err = ApsZclError::Nwk(NwkError::ReplayDetected);
        assert!(aps_nwk_err.to_string().contains("replay"));
        assert!(StdError::source(&aps_nwk_err).is_some());

        let host_nwk_err = HostError::Nwk(NwkError::BufferTooSmall);
        assert!(!host_nwk_err.to_string().is_empty());
        assert!(StdError::source(&host_nwk_err).is_some());

        let host_aps_err = HostError::ApsZcl(ApsZclError::BufferTooSmall);
        assert!(!host_aps_err.to_string().is_empty());
        assert!(StdError::source(&host_aps_err).is_some());

        let host_iid_err = HostError::WrongIid(Iid::Thread);
        assert!(!host_iid_err.to_string().is_empty());
        assert!(StdError::source(&host_iid_err).is_none());

        let host_tclk_err = HostError::MissingPendingTclk(DEVICE_IEEE);
        assert!(host_tclk_err.to_string().contains("TCLK"));
        assert!(StdError::source(&host_tclk_err).is_none());
    }

    #[test]
    fn dedup_state_cache_ttl_expiration_invalidation_and_zero_ttl() {
        let mut shaper = StormShaper::new(StormShaperConfig::default());
        assert_eq!(shaper.config().state_ttl_us, DEFAULT_STATE_TTL_US);

        // Configure a 5-second TTL for deterministic testing.
        shaper.set_state_ttl_us(5_000_000);
        shaper.update_light_state_at(0x2001, true, 1_000_000);

        // Within TTL (elapsed = 4,999,999 us < 5,000,000 us) -> deduplicated!
        assert!(!shaper.enqueue_light_on_off(0x2001, true, 5_999_999));
        assert_eq!(shaper.stats().deduped_commands, 1);

        // At TTL boundary (elapsed = 5,000,000 us >= 5,000,000 us) -> cache stale, command accepted!
        assert!(shaper.enqueue_light_on_off(0x2001, true, 6_000_000));
        // Flush so pending_on_off is empty before next checks.
        let _ = shaper.tick(6_200_000);

        // Backwards-compatible update_light_state uses last_tick_us (6,200,000).
        shaper.update_light_state(0x2002, false);
        assert!(!shaper.enqueue_light_on_off(0x2002, false, 11_199_999));
        // Explicit invalidation immediately bypasses dedup even within TTL.
        shaper.invalidate_light_state(0x2002);
        assert!(shaper.enqueue_light_on_off(0x2002, false, 11_199_999));
        let _ = shaper.tick(11_400_000);

        // TTL == 0 disables state-based deduplication completely.
        shaper.set_state_ttl_us(0);
        shaper.update_light_state_at(0x2003, true, 12_000_000);
        assert!(shaper.enqueue_light_on_off(0x2003, true, 12_000_000));

        // Partial-group coalescing must NOT trust an expired cached state for an omitted member.
        shaper.set_state_ttl_us(5_000_000);
        shaper.register_group(0x1010, [0x3001, 0x3002, 0x3003]);
        // 0x3003 was last known OFF at t = 20_000_000; at t = 26_000_000 it is stale (> 5s).
        shaper.update_light_state_at(0x3003, false, 20_000_000);
        let _ = shaper.tick(25_900_000);
        assert!(shaper.enqueue_light_on_off(0x3001, false, 26_000_000));
        assert!(shaper.enqueue_light_on_off(0x3002, false, 26_001_000));
        let flushed = shaper.tick(26_150_000);
        assert!(
            !flushed
                .iter()
                .any(|tx| matches!(tx, ScheduledTx::GroupcastOnOff { .. })),
            "expired cached state must not authorize a partial groupcast"
        );
    }

    #[test]
    fn post_groupcast_verification_sweep_stagger_cancel_and_corrective_retry() {
        // 1. Disabled by default: Groupcast schedules zero verifications.
        let mut shaper = StormShaper::new(StormShaperConfig::default());
        shaper.register_group(0x1001, [0x2001, 0x2002, 0x2003]);
        assert!(shaper.enqueue_light_on_off(0x2001, true, 0));
        assert!(shaper.enqueue_light_on_off(0x2002, true, 1_000));
        assert!(shaper.enqueue_light_on_off(0x2003, true, 2_000));
        let gc = shaper.tick(100_000);
        assert_eq!(
            gc,
            vec![ScheduledTx::GroupcastOnOff {
                group_id: 0x1001,
                on: true,
            }]
        );
        assert_eq!(shaper.pending_verifications(), 0);
        assert!(shaper.tick(500_000).is_empty());

        // 2. Enable verification sweep (delay = 150 ms, stagger = 25 ms) and verify all 3 probes fire staggered.
        shaper.set_verification_sweep(true, 150_000, 25_000);
        assert!(shaper.enqueue_light_on_off(0x2001, false, 1_000_000));
        assert!(shaper.enqueue_light_on_off(0x2002, false, 1_001_000));
        assert!(shaper.enqueue_light_on_off(0x2003, false, 1_002_000));
        let gc2 = shaper.tick(1_100_000);
        assert_eq!(
            gc2,
            vec![ScheduledTx::GroupcastOnOff {
                group_id: 0x1001,
                on: false,
            }]
        );
        assert_eq!(shaper.pending_verifications(), 3);

        // Before delay (1,100,000 + 150,000 = 1,250,000) -> no probes yet.
        assert!(shaper.tick(1_249_999).is_empty());

        // Probe 1 at 1,250,000 -> 0x2001 ZCL ReadAttributes(OnOff 0x0000).
        let p1 = shaper.tick(1_250_000);
        assert_eq!(p1.len(), 1);
        match &p1[0] {
            ScheduledTx::Unicast(u) => {
                assert_eq!(u.dst_addr, 0x2001);
                assert_eq!(u.cluster_id, CLUSTER_ON_OFF);
                let (hdr, attrs) = parse_zcl_read_attributes(&u.payload).unwrap();
                assert_eq!(hdr.cmd_id, ZCL_CMD_READ_ATTRIBUTES);
                assert_eq!(attrs, vec![ZCL_ATTR_ON_OFF]);
                assert!(shaper.on_aps_ack(u.dst_addr, u.aps_counter));
            }
            other => panic!("expected Unicast ReadAttributes probe, got {other:?}"),
        }

        // Probe 2 at 1,275,000 -> 0x2002.
        assert!(shaper.tick(1_274_999).is_empty());
        let p2 = shaper.tick(1_275_000);
        assert_eq!(p2.len(), 1);
        match &p2[0] {
            ScheduledTx::Unicast(u) => {
                assert_eq!(u.dst_addr, 0x2002);
                let (_, attrs) = parse_zcl_read_attributes(&u.payload).unwrap();
                assert_eq!(attrs, vec![ZCL_ATTR_ON_OFF]);
                assert!(shaper.on_aps_ack(u.dst_addr, u.aps_counter));
            }
            other => panic!("expected Unicast ReadAttributes probe, got {other:?}"),
        }

        // Probe 3 at 1,300,000 -> 0x2003.
        assert!(shaper.tick(1_299_999).is_empty());
        let p3 = shaper.tick(1_300_000);
        assert_eq!(p3.len(), 1);
        match &p3[0] {
            ScheduledTx::Unicast(u) => {
                assert_eq!(u.dst_addr, 0x2003);
                let (_, attrs) = parse_zcl_read_attributes(&u.payload).unwrap();
                assert_eq!(attrs, vec![ZCL_ATTR_ON_OFF]);
                assert!(shaper.on_aps_ack(u.dst_addr, u.aps_counter));
            }
            other => panic!("expected Unicast ReadAttributes probe, got {other:?}"),
        }
        assert_eq!(shaper.stats().verification_probes_sent, 3);

        // Confirm all 3 bulbs converged to OFF.
        shaper.confirm_light_state(0x2001, false, 1_310_000);
        shaper.confirm_light_state(0x2002, false, 1_311_000);
        shaper.confirm_light_state(0x2003, false, 1_312_000);
        assert_eq!(shaper.pending_verifications(), 0);

        // 3. Confirming 2 bulbs cancels their probes; mismatch on 3rd triggers corrective unicast retry!
        assert!(shaper.enqueue_light_on_off(0x2001, true, 2_000_000));
        assert!(shaper.enqueue_light_on_off(0x2002, true, 2_001_000));
        assert!(shaper.enqueue_light_on_off(0x2003, true, 2_002_000));
        let gc3 = shaper.tick(2_100_000);
        assert_eq!(
            gc3,
            vec![ScheduledTx::GroupcastOnOff {
                group_id: 0x1001,
                on: true,
            }]
        );
        assert_eq!(shaper.pending_verifications(), 3);

        // Confirm bulbs 0x2001 and 0x2002 before their probes are due -> cancels their probes!
        shaper.confirm_light_state(0x2001, true, 2_150_000);
        shaper.confirm_light_state(0x2002, true, 2_160_000);
        assert_eq!(shaper.pending_verifications(), 1);

        // At 0x2001 and 0x2002 due times (2,250,000 and 2,275,000) -> nothing emitted!
        assert!(shaper.tick(2_250_000).is_empty());
        assert!(shaper.tick(2_275_000).is_empty());

        // At 0x2003 due time (2,300,000) -> ReadAttributes probe emitted for 0x2003!
        let probe3 = shaper.tick(2_300_000);
        assert_eq!(probe3.len(), 1);
        match &probe3[0] {
            ScheduledTx::Unicast(u) => {
                assert_eq!(u.dst_addr, 0x2003);
                let (_, attrs) = parse_zcl_read_attributes(&u.payload).unwrap();
                assert_eq!(attrs, vec![ZCL_ATTR_ON_OFF]);
                assert!(shaper.on_aps_ack(u.dst_addr, u.aps_counter));
            }
            other => panic!("expected ReadAttributes probe for 0x2003, got {other:?}"),
        }

        // 0x2003 replies that it is still OFF (mismatch vs expected ON) -> corrective unicast OnOff::On!
        shaper.confirm_light_state(0x2003, false, 2_310_000);
        assert_eq!(shaper.pending_verifications(), 0);
        assert_eq!(shaper.known_light_state(0x2003), Some(false));
        assert_eq!(shaper.stats().verification_retries_enqueued, 1);

        // Once unicast pacing (20 ms after 2,300,000) elapses, corrective unicast OnOff::On fires!
        let retry = shaper.tick(2_320_000);
        assert_eq!(retry.len(), 1);
        match &retry[0] {
            ScheduledTx::Unicast(u) => {
                assert_eq!(u.dst_addr, 0x2003);
                assert_eq!(u.cluster_id, CLUSTER_ON_OFF);
                let (_, cmd) = parse_zcl_on_off(&u.payload).unwrap();
                assert_eq!(cmd, OnOffCmd::On);
            }
            other => panic!("expected corrective unicast OnOff::On, got {other:?}"),
        }
    }

    #[test]
    fn aps_tunnel_data_router_join_trust_center_rejoin_and_device_left_cleanup() {
        // 1. ApsTunnelData codec roundtrip & error cases.
        let inner = vec![0x21, 0x05, 0xAA, 0xBB, 0xCC];
        let encoded = build_aps_tunnel_data(DEVICE_IEEE, &inner);
        assert_eq!(encoded[0], APS_CMD_TUNNEL_DATA);
        assert_eq!(&encoded[1..9], &DEVICE_IEEE.to_le_bytes());
        assert_eq!(&encoded[9..], inner.as_slice());
        let decoded = parse_aps_tunnel_data(&encoded).unwrap();
        assert_eq!(decoded.dst_ieee, DEVICE_IEEE);
        assert_eq!(decoded.inner_aps_frame, inner);
        assert_eq!(
            parse_aps_tunnel_data(&[0x0E; 8]),
            Err(ApsZclError::TooShort)
        );
        assert_eq!(
            parse_aps_tunnel_data(&[0x05; 10]),
            Err(ApsZclError::InvalidCommand(0x05))
        );

        let cfg = ZigbeeHostConfig::new(0x1A62, COORD_IEEE, TEST_NWK_KEY, 15);
        let mut host = ZigbeeHost::new(cfg);

        let router_short = 0x2222u16;
        let router_ieee = 0x0015_8D00_AAAA_2222u64;
        let router_tclk = [0x7Au8; 16];
        host.register_pending_tclk(router_ieee, router_tclk);
        let (ok, _) = host
            .handle_tclk_verify_key(
                router_short,
                &VerifyKeyCommand::for_tclk(router_ieee, &router_tclk),
            )
            .unwrap();
        assert!(ok);
        let child_short = 0x7777u16;
        let child_ieee = DEVICE_IEEE;

        // Provision a verified unique TCLK for child_ieee.
        let unique_tclk: [u8; 16] = [
            0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0xFF, 0x11, 0x22,
            0x33, 0x44,
        ];
        host.register_pending_tclk(child_ieee, unique_tclk);
        let verify_cmd = VerifyKeyCommand::for_tclk(child_ieee, &unique_tclk);
        let (ok, _) = host
            .handle_tclk_verify_key(child_short, &verify_cmd)
            .unwrap();
        assert!(ok);
        assert_eq!(host.device_link_key(child_ieee), unique_tclk);

        // Seed source route and incoming frame counter for child_ieee so we can verify DeviceLeft purges all of them.
        let rr_payload = [NWK_CMD_ROUTE_RECORD, 1, 0x22, 0x22];
        let rr_rx = wrap_device_spinel_data(
            0x1A62,
            child_short,
            child_ieee,
            &TEST_NWK_KEY,
            5,
            NwkFrameType::Command,
            &rr_payload,
        );
        host.handle_spinel_rx(&rr_rx, 1_000).unwrap();
        assert!(host.source_routes().get(child_short).is_some());
        assert_eq!(host.export_incoming_frame_counters(), vec![(child_ieee, 5)]);

        // 2. TrustCenterRejoin (0x03) while permit_join is CLOSED: allowed for already-known device,
        //    tunneled in APS_CMD_TUNNEL_DATA to parent router using the device's verified TCLK!
        assert!(!host.is_permit_join_open(2_000));
        let tcr = UpdateDeviceCommand {
            device_ieee: child_ieee,
            device_short: child_short,
            status: UpdateDeviceStatus::TrustCenterRejoin,
        };
        let tcr_aps =
            encrypt_aps_cmd_for_test(1, 1, router_ieee, false, &router_tclk, &tcr.encode());
        let tcr_rx = wrap_device_spinel_data(
            0x1A62,
            router_short,
            router_ieee,
            &TEST_NWK_KEY,
            10,
            NwkFrameType::Data,
            &tcr_aps,
        );
        assert_eq!(
            host.handle_spinel_rx(&tcr_rx, 2_000).unwrap(),
            HostEvent::UpdateDevice(tcr)
        );
        let tcr_tx = host.tick(2_000);
        assert_eq!(tcr_tx.len(), 1);
        let tcr_mac = parse_frame(decode_spinel_frame(&tcr_tx[0]).unwrap().payload).unwrap();
        let tcr_nwk = decrypt_nwk_frame(tcr_mac.payload, &TEST_NWK_KEY, None).unwrap();
        assert_eq!(tcr_nwk.header.dst_addr, router_short);
        let (_, outer_len) = ApsHeader::parse(&tcr_nwk.payload).unwrap();
        let tunnel = parse_aps_tunnel_data(&tcr_nwk.payload[outer_len..]).unwrap();
        assert_eq!(tunnel.dst_ieee, child_ieee);
        let (_, _, tk_cmd) =
            parse_transport_key_aps(&tunnel.inner_aps_frame, &unique_tclk, Some(COORD_IEEE))
                .unwrap();
        assert_eq!(tk_cmd.network_key, TEST_NWK_KEY);
        assert_eq!(tk_cmd.dst_ieee, child_ieee);

        // Unknown device TrustCenterRejoin while permit_join is CLOSED MUST NOT receive NWK key.
        let unknown_ieee = 0x0015_8D00_DEAD_BEEFu64;
        let unknown_tcr = UpdateDeviceCommand {
            device_ieee: unknown_ieee,
            device_short: 0x7778,
            status: UpdateDeviceStatus::TrustCenterRejoin,
        };
        let unk_aps = encrypt_aps_cmd_for_test(
            2,
            2,
            router_ieee,
            false,
            &router_tclk,
            &unknown_tcr.encode(),
        );
        let unk_rx = wrap_device_spinel_data(
            0x1A62,
            router_short,
            router_ieee,
            &TEST_NWK_KEY,
            11,
            NwkFrameType::Data,
            &unk_aps,
        );
        assert_eq!(
            host.handle_spinel_rx(&unk_rx, 2_500).unwrap(),
            HostEvent::UpdateDevice(unknown_tcr)
        );
        assert!(host.tick(2_500).is_empty());

        // 3. DeviceLeft (0x02): removes device from short_to_ieee, device_link_keys,
        //    pending_tclk_keys, source_routes, and incoming_frame_counters!
        host.register_pending_tclk(child_ieee, [0x99; 16]);
        let left = UpdateDeviceCommand {
            device_ieee: child_ieee,
            device_short: child_short,
            status: UpdateDeviceStatus::DeviceLeft,
        };
        let left_aps =
            encrypt_aps_cmd_for_test(3, 3, router_ieee, false, &router_tclk, &left.encode());
        let left_rx = wrap_device_spinel_data(
            0x1A62,
            router_short,
            router_ieee,
            &TEST_NWK_KEY,
            12,
            NwkFrameType::Data,
            &left_aps,
        );
        assert_eq!(
            host.handle_spinel_rx(&left_rx, 3_000).unwrap(),
            HostEvent::DeviceLeft {
                short_addr: child_short,
                ieee: child_ieee,
            }
        );
        assert_eq!(host.short_to_ieee(child_short), None);
        // Active link key was purged & zeroized -> falls back to ZIGBEE_ALLIANCE_09_KEY.
        assert_eq!(host.device_link_key(child_ieee), ZIGBEE_ALLIANCE_09_KEY);
        assert!(host.source_routes().get(child_short).is_none());
        assert!(!host
            .export_incoming_frame_counters()
            .iter()
            .any(|&(ieee, _)| ieee == child_ieee));
    }

    #[test]
    fn multihop_relayed_tclk_exchange_uses_originator_ieee_not_relay_aux_ieee() {
        use ieee802154_core::aes_ccm::{ccm_star_encrypt, SecurityLevel};

        let cfg = ZigbeeHostConfig::new(0x1A62, COORD_IEEE, TEST_NWK_KEY, 15);
        let mut host = ZigbeeHost::new(cfg);

        let relay_short = 0x2222u16;
        let relay_ieee = 0xAAAA_AAAA_AAAA_AAAAu64;
        let orig_short = 0x5555u16;
        let orig_ieee = 0xBBBB_BBBB_BBBB_BBBBu64;

        // Register install code + staged CSPRNG TCLK for the originator (0xBBBB...).
        let install_code: [u8; 18] = [
            0x83, 0xFE, 0xD3, 0x40, 0x7A, 0x93, 0x97, 0x23, 0xA5, 0xC6, 0x39, 0xB2, 0x69, 0x16,
            0xD5, 0x05, 0xC3, 0xB5,
        ];
        let orig_install_key = host
            .register_install_code(orig_ieee, &install_code)
            .unwrap();
        let new_tclk: [u8; 16] = [
            0x10, 0x21, 0x32, 0x43, 0x54, 0x65, 0x76, 0x87, 0x98, 0xA9, 0xBA, 0xCB, 0xDC, 0xED,
            0xFE, 0x0F,
        ];
        host.register_pending_tclk(orig_ieee, new_tclk);

        // Helper to build a 2-hop relayed NWK frame:
        // MAC src = relay_short, NWK aux.source_ieee = relay_ieee (0xAAAA...),
        // NWK header src_addr = orig_short, optional nwk_src_ieee = Some(orig_ieee).
        let wrap_relayed = |nwk_fc: u32, nwk_src_ieee: Option<u64>, aps_bytes: &[u8]| -> Vec<u8> {
            let mut nwk_fcf = NwkFrameControl::data_secured();
            nwk_fcf.src_ieee = nwk_src_ieee.is_some();
            let nwk_hdr = NwkHeader {
                frame_ctrl: nwk_fcf,
                dst_addr: COORDINATOR_SHORT_ADDR,
                src_addr: orig_short,
                radius: 9,
                seq_num: nwk_fc as u8,
                dst_ieee: None,
                src_ieee: nwk_src_ieee,
                multicast_ctrl: None,
                source_route: None,
            };
            let nwk_aux = NwkAuxSecHeader::network_key(nwk_fc, relay_ieee, 0);
            let enc_nwk = encrypt_nwk_frame(&nwk_hdr, &nwk_aux, aps_bytes, &TEST_NWK_KEY).unwrap();
            wrap_raw_nwk_spinel(0x1A62, relay_short, &enc_nwk)
        };

        // 1. Build an APS-encrypted Request-Key encrypted under orig_install_key with nonce src = orig_ieee
        //    (and extended_nonce = false so decryption relies on fallback aps_originator_ieee!).
        let req_aps_hdr = ApsHeader::command(1, true, false).encode();
        let aps_aux = NwkAuxSecHeader {
            key_type: ZigbeeKeyType::DataKey,
            extended_nonce: false,
            sec_ctrl_upper: 0,
            frame_counter: 1,
            source_ieee: None,
            key_seq_num: None,
        };
        let mut aps_aad = Vec::new();
        aps_aad.extend_from_slice(&req_aps_hdr);
        aps_aad.extend_from_slice(&aps_aux.encode_crypto());
        let mut req_ct = RequestKeyCommand::trust_center_link_key().encode();
        let aps_nonce = build_zigbee_nonce(orig_ieee, 1, aps_aux.sec_ctrl_crypto());
        let mut mic = [0u8; 4];
        ccm_star_encrypt(
            &orig_install_key,
            &aps_nonce,
            &aps_aad,
            &mut req_ct,
            SecurityLevel::EncMic32,
            &mut mic,
        )
        .unwrap();
        let mut aps_req_frame = req_aps_hdr;
        aps_req_frame.extend_from_slice(&aps_aux.encode_wire());
        aps_req_frame.extend_from_slice(&req_ct);
        aps_req_frame.extend_from_slice(&mic);

        // Relayed with nwk.header.src_ieee = Some(orig_ieee) while nwk_aux.source_ieee = relay_ieee!
        let req_rx = wrap_relayed(10, Some(orig_ieee), &aps_req_frame);
        assert_eq!(
            host.handle_spinel_rx(&req_rx, 1_000).unwrap(),
            HostEvent::TclkRequested {
                src_addr: orig_short,
                device_ieee: orig_ieee,
            }
        );

        // Coordinator emits Transport-Key (0x04 TCLK) encrypted under orig_install_key for orig_ieee.
        let tk_frames = host.tick(1_000);
        assert_eq!(tk_frames.len(), 1);
        let tk_mac = parse_frame(decode_spinel_frame(&tk_frames[0]).unwrap().payload).unwrap();
        let tk_nwk = decrypt_nwk_frame(tk_mac.payload, &TEST_NWK_KEY, None).unwrap();
        assert_eq!(tk_nwk.header.dst_addr, orig_short);
        let (_, _, tk_cmd) =
            parse_transport_link_key_aps(&tk_nwk.payload, &orig_install_key, Some(COORD_IEEE))
                .unwrap();
        assert_eq!(tk_cmd.dst_ieee, orig_ieee);
        assert_eq!(tk_cmd.link_key, new_tclk);

        // 2. Relayed APS-encrypted Verify-Key WITHOUT nwk.header.src_ieee (resolves orig_ieee via short_to_ieee[orig_short]!),
        //    while nwk_aux.source_ieee is still relay_ieee (0xAAAA...)!
        let verify = VerifyKeyCommand::for_tclk(orig_ieee, &new_tclk);
        let verify_aps =
            encrypt_aps_cmd_for_test(2, 2, orig_ieee, false, &orig_install_key, &verify.encode());
        let verify_rx = wrap_relayed(11, None, &verify_aps);
        assert_eq!(
            host.handle_spinel_rx(&verify_rx, 2_000).unwrap(),
            HostEvent::TclkVerified {
                device_ieee: orig_ieee,
            }
        );
        assert_eq!(host.device_link_key(orig_ieee), new_tclk);
        // Relay router's link key was NOT modified!
        assert_eq!(host.device_link_key(relay_ieee), ZIGBEE_ALLIANCE_09_KEY);

        let confirm_frames = host.tick(2_000);
        assert_eq!(confirm_frames.len(), 1);
        let c_mac = parse_frame(decode_spinel_frame(&confirm_frames[0]).unwrap().payload).unwrap();
        let c_nwk = decrypt_nwk_frame(c_mac.payload, &TEST_NWK_KEY, None).unwrap();
        let (_, c_aps_len) = ApsHeader::parse(&c_nwk.payload).unwrap();
        let confirm = ConfirmKeyCommand::parse(&c_nwk.payload[c_aps_len..]).unwrap();
        assert_eq!(confirm.status, APS_STATUS_SUCCESS);
        assert_eq!(confirm.dst_ieee, orig_ieee);
    }

    #[test]
    fn mac_association_accepts_ffd_router_and_rejects_rfd_end_device() {
        let cfg = ZigbeeHostConfig::new(0x1A62, COORD_IEEE, TEST_NWK_KEY, 15);
        let mut host = ZigbeeHost::new(cfg);

        let build_assoc_req = |device_ieee: u64, capability: u8| -> Vec<u8> {
            let payload = [MAC_CMD_ASSOCIATION_REQUEST, capability];
            let builder = FrameBuilder {
                fcf: FrameControl {
                    frame_type: FrameType::MacCommand,
                    security_enabled: false,
                    frame_pending: false,
                    ack_request: true,
                    pan_id_compression: false,
                    seq_num_suppression: false,
                    ie_present: false,
                    dst_addr_mode: AddrMode::Short,
                    frame_version: FrameVersion::Ieee2003,
                    src_addr_mode: AddrMode::Extended,
                },
                seq_num: Some(1),
                dst_pan_id: Some(0x1A62),
                dst_addr: Addr::Short(COORDINATOR_SHORT_ADDR),
                src_pan_id: Some(0xFFFF),
                src_addr: Addr::Extended(device_ieee),
                aux_security: None,
                header_ies: &[],
                payload: &payload,
            };
            let mut psdu = [0u8; MAX_PSDU_LEN];
            let len = build_frame(&builder, &mut psdu).unwrap();
            let sp = SpinelFrame {
                header: SpinelHeader::new(Iid::Zigbee, 0),
                cmd: SpinelCmd::PropValueIs,
                prop: Some(SpinelProp::StreamRaw),
                payload: &psdu[..len],
            };
            let mut raw = vec![0u8; len + 16];
            let sp_len = encode_spinel_frame(&sp, &mut raw).unwrap();
            raw.truncate(sp_len);
            raw
        };

        let rfd_ieee = 0x0015_8D00_1111_0001u64;
        let ffd1_ieee = 0x0015_8D00_2222_0001u64;
        let ffd2_ieee = 0x0015_8D00_2222_0002u64;

        // 1. While permit_join is CLOSED -> rejected with PAN_ACCESS_DENIED (0x02).
        let closed_req = build_assoc_req(ffd1_ieee, 0b1000_1110);
        assert_eq!(
            host.handle_spinel_rx(&closed_req, 500).unwrap(),
            HostEvent::AssociationResponded {
                device_ieee: ffd1_ieee,
                assigned_short: 0xFFFF,
                status: MAC_ASSOC_STATUS_PAN_ACCESS_DENIED,
            }
        );
        let _ = host.tick(500);

        // 2. Open permit_join.
        host.permit_join(60, 1_000);

        // 3. RFD End Device (bit 1 = 0) -> rejected with PAN_AT_CAPACITY (0x01) (MAX_END_DEVICE_CHILDREN = 0).
        let rfd_req = build_assoc_req(rfd_ieee, 0b1000_0000);
        assert_eq!(
            host.handle_spinel_rx(&rfd_req, 2_000).unwrap(),
            HostEvent::AssociationResponded {
                device_ieee: rfd_ieee,
                assigned_short: 0xFFFF,
                status: MAC_ASSOC_STATUS_PAN_AT_CAPACITY,
            }
        );
        let rfd_tx = host.tick(2_000);
        assert_eq!(rfd_tx.len(), 1);
        let rfd_mac = parse_frame(decode_spinel_frame(&rfd_tx[0]).unwrap().payload).unwrap();
        assert_eq!(rfd_mac.prefix.fcf.frame_type, FrameType::MacCommand);
        assert_eq!(rfd_mac.prefix.dst_addr, Addr::Extended(rfd_ieee));
        assert_eq!(
            rfd_mac.payload,
            &[
                MAC_CMD_ASSOCIATION_RESPONSE,
                0xFF,
                0xFF,
                MAC_ASSOC_STATUS_PAN_AT_CAPACITY
            ]
        );

        // 4. FFD Routers (bit 1 = 1) -> accepted with unique short addresses starting at 0x1000.
        let ffd1_req = build_assoc_req(ffd1_ieee, 0b1000_1110);
        assert_eq!(
            host.handle_spinel_rx(&ffd1_req, 3_000).unwrap(),
            HostEvent::AssociationResponded {
                device_ieee: ffd1_ieee,
                assigned_short: 0x1000,
                status: MAC_ASSOC_STATUS_SUCCESS,
            }
        );
        assert_eq!(host.short_to_ieee(0x1000), Some(ffd1_ieee));
        let ffd1_tx = host.tick(3_000);
        assert_eq!(ffd1_tx.len(), 1);
        let ffd1_mac = parse_frame(decode_spinel_frame(&ffd1_tx[0]).unwrap().payload).unwrap();
        assert_eq!(
            ffd1_mac.payload,
            &[
                MAC_CMD_ASSOCIATION_RESPONSE,
                0x00,
                0x10,
                MAC_ASSOC_STATUS_SUCCESS
            ]
        );

        let ffd2_req = build_assoc_req(ffd2_ieee, 0b1000_1110);
        assert_eq!(
            host.handle_spinel_rx(&ffd2_req, 4_000).unwrap(),
            HostEvent::AssociationResponded {
                device_ieee: ffd2_ieee,
                assigned_short: 0x1001,
                status: MAC_ASSOC_STATUS_SUCCESS,
            }
        );
        assert_eq!(host.short_to_ieee(0x1001), Some(ffd2_ieee));
        let _ = host.tick(4_000);
    }

    #[test]
    fn nwk_route_request_reply_network_status_invalidation_and_link_status_rx() {
        // 1. Codec roundtrips for RouteRequestCmd, RouteReplyCmd, NetworkStatusCmd.
        let rreq = RouteRequestCmd {
            options: 0x00,
            route_req_id: 0x42,
            dst_addr: COORDINATOR_SHORT_ADDR,
            path_cost: 3,
            dst_ieee: Some(COORD_IEEE),
        };
        let rreq_wire = build_route_request_cmd(&rreq);
        let rreq_parsed = parse_route_request_cmd(&rreq_wire).unwrap();
        assert_eq!(rreq_parsed.route_req_id, 0x42);
        assert_eq!(rreq_parsed.dst_addr, COORDINATOR_SHORT_ADDR);
        assert_eq!(rreq_parsed.path_cost, 3);
        assert_eq!(rreq_parsed.dst_ieee, Some(COORD_IEEE));

        let rrep = RouteReplyCmd {
            options: 0x00,
            route_req_id: 0x42,
            originator_addr: 0x3333,
            responder_addr: COORDINATOR_SHORT_ADDR,
            path_cost: 2,
            originator_ieee: Some(DEVICE_IEEE),
            responder_ieee: Some(COORD_IEEE),
        };
        let rrep_wire = build_route_reply_cmd(&rrep);
        let rrep_parsed = parse_route_reply_cmd(&rrep_wire).unwrap();
        assert_eq!(rrep_parsed.route_req_id, 0x42);
        assert_eq!(rrep_parsed.originator_addr, 0x3333);
        assert_eq!(rrep_parsed.responder_addr, COORDINATOR_SHORT_ADDR);
        assert_eq!(rrep_parsed.originator_ieee, Some(DEVICE_IEEE));
        assert_eq!(rrep_parsed.responder_ieee, Some(COORD_IEEE));

        let ns = NetworkStatusCmd {
            status_code: NWK_STATUS_SOURCE_ROUTE_FAILURE,
            target_addr: 0x4567,
        };
        let ns_wire = build_network_status_cmd(&ns);
        assert_eq!(parse_network_status_cmd(&ns_wire).unwrap(), ns);

        let cfg = ZigbeeHostConfig::new(0x1A62, COORD_IEEE, TEST_NWK_KEY, 15);
        let mut host = ZigbeeHost::new(cfg);

        // 2. Incoming NWK Route Request targeting coordinator -> auto-replies with Route Reply.
        let rreq_no_ieee = RouteRequestCmd {
            options: 0x00,
            route_req_id: 0x77,
            dst_addr: COORDINATOR_SHORT_ADDR,
            path_cost: 1,
            dst_ieee: None,
        };
        let rreq_rx = wrap_device_spinel_data(
            0x1A62,
            0x3333,
            DEVICE_IEEE,
            &TEST_NWK_KEY,
            1,
            NwkFrameType::Command,
            &build_route_request_cmd(&rreq_no_ieee),
        );
        assert_eq!(
            host.handle_spinel_rx(&rreq_rx, 1_000).unwrap(),
            HostEvent::NwkCommand {
                src_addr: 0x3333,
                cmd_id: NWK_CMD_ROUTE_REQUEST,
            }
        );
        let rrep_tx = host.tick(1_000);
        assert_eq!(rrep_tx.len(), 1);
        let rrep_mac = parse_frame(decode_spinel_frame(&rrep_tx[0]).unwrap().payload).unwrap();
        let rrep_nwk = decrypt_nwk_frame(rrep_mac.payload, &TEST_NWK_KEY, None).unwrap();
        assert_eq!(rrep_nwk.header.frame_ctrl.frame_type, NwkFrameType::Command);
        assert_eq!(rrep_nwk.header.dst_addr, 0x3333);
        let parsed_reply = parse_route_reply_cmd(&rrep_nwk.payload).unwrap();
        assert_eq!(parsed_reply.route_req_id, 0x77);
        assert_eq!(parsed_reply.originator_addr, 0x3333);
        assert_eq!(parsed_reply.responder_addr, COORDINATOR_SHORT_ADDR);

        // 3. Incoming NWK Network Status invalidates cached source route on 0x00, 0x0B, 0x0C.
        for (i, &code) in [
            NWK_STATUS_NO_ROUTE_AVAILABLE,
            NWK_STATUS_SOURCE_ROUTE_FAILURE,
            NWK_STATUS_MANY_TO_ONE_ROUTE_FAILURE,
        ]
        .iter()
        .enumerate()
        {
            let target = 0x5000 + (i as u16);
            let rr_payload = [NWK_CMD_ROUTE_RECORD, 1, 0x33, 0x33];
            let rr_rx = wrap_device_spinel_data(
                0x1A62,
                target,
                0x0015_8D00_5000_0000 + (i as u64),
                &TEST_NWK_KEY,
                1,
                NwkFrameType::Command,
                &rr_payload,
            );
            host.handle_spinel_rx(&rr_rx, 2_000 + (i as u64) * 100)
                .unwrap();
            assert!(host.source_routes().get(target).is_some());

            let ns_cmd = build_network_status_cmd(&NetworkStatusCmd {
                status_code: code,
                target_addr: target,
            });
            let ns_rx = wrap_device_spinel_data(
                0x1A62,
                0x3333,
                DEVICE_IEEE,
                &TEST_NWK_KEY,
                2 + (i as u32),
                NwkFrameType::Command,
                &ns_cmd,
            );
            assert_eq!(
                host.handle_spinel_rx(&ns_rx, 2_050 + (i as u64) * 100)
                    .unwrap(),
                HostEvent::NwkCommand {
                    src_addr: 0x3333,
                    cmd_id: NWK_CMD_NETWORK_STATUS,
                }
            );
            assert!(
                host.source_routes().get(target).is_none(),
                "status 0x{code:02X} must invalidate cached source route"
            );
        }

        // 4. Incoming NWK Link Status (0x08) updates neighbor_link_costs table.
        let ls_payload = build_link_status_cmd(
            &[
                LinkStatusEntry {
                    neighbor_addr: COORDINATOR_SHORT_ADDR,
                    incoming_cost: 1,
                    outgoing_cost: 2,
                },
                LinkStatusEntry {
                    neighbor_addr: 0x4444,
                    incoming_cost: 3,
                    outgoing_cost: 5,
                },
            ],
            true,
            true,
        );
        let ls_rx = wrap_device_spinel_data(
            0x1A62,
            0x3333,
            DEVICE_IEEE,
            &TEST_NWK_KEY,
            10,
            NwkFrameType::Command,
            &ls_payload,
        );
        assert_eq!(
            host.handle_spinel_rx(&ls_rx, 4_000).unwrap(),
            HostEvent::NwkCommand {
                src_addr: 0x3333,
                cmd_id: NWK_CMD_LINK_STATUS,
            }
        );
        assert_eq!(host.neighbor_link_cost(0x3333), Some((1, 2)));
        assert_eq!(
            host.neighbors().get(0x3333).map(|n| n.outgoing_cost),
            Some(1)
        );
        assert_eq!(host.neighbor_link_cost(0x4444), None);
        assert_eq!(host.neighbor_link_cost(0x9999), None);
    }

    #[test]
    fn permit_join_closed_no_short_to_ieee_poisoning_rejoin_reject_and_counter_reset() {
        let cfg = ZigbeeHostConfig::new(0x1A62, COORD_IEEE, TEST_NWK_KEY, 15);
        let mut host = ZigbeeHost::new(cfg);

        let router_short = 0x2222u16;
        let router_ieee = 0x0015_8D00_AAAA_2222u64;
        let spoof_short = 0x7777u16;
        let spoof_ieee = 0x0015_8D00_DEAD_0001u64;

        // 1. Permit-Join CLOSED: StandardUnsecuredJoin MUST NOT poison short_to_ieee or send Transport-Key.
        assert!(!host.is_permit_join_open(1_000));
        let unsec_join = UpdateDeviceCommand {
            device_ieee: spoof_ieee,
            device_short: spoof_short,
            status: UpdateDeviceStatus::StandardUnsecuredJoin,
        };
        let mut aps = ApsHeader::command(1, false, false).encode();
        aps.extend_from_slice(&unsec_join.encode());
        let rx = wrap_device_spinel_data(
            0x1A62,
            router_short,
            router_ieee,
            &TEST_NWK_KEY,
            1,
            NwkFrameType::Data,
            &aps,
        );
        assert_eq!(
            host.handle_spinel_rx(&rx, 1_000).unwrap(),
            HostEvent::UpdateDevice(unsec_join)
        );
        assert_eq!(host.short_to_ieee(spoof_short), None);
        assert!(host.tick(1_000).is_empty());

        // 2. Permit-Join CLOSED: TrustCenterRejoin MUST be rejected for an unknown device even if
        //    it was previously seen in short_to_ieee (without a provisioned link key or install code).
        let seen_short = 0x7778u16;
        let seen_ieee = 0x0015_8D00_DEAD_0002u64;
        let annce = DeviceAnnce {
            tsn: 1,
            nwk_addr: seen_short,
            ieee_addr: seen_ieee,
            capability: 0b0000_1110,
        };
        let mut annce_aps =
            ApsHeader::zdo(ApsDeliveryMode::Broadcast, ZDO_DEVICE_ANNCE, 1, false).encode();
        annce_aps.extend_from_slice(&annce.encode());
        let annce_rx = wrap_device_spinel_data(
            0x1A62,
            seen_short,
            seen_ieee,
            &TEST_NWK_KEY,
            50,
            NwkFrameType::Data,
            &annce_aps,
        );
        host.handle_spinel_rx(&annce_rx, 1_500).unwrap();
        assert_eq!(host.short_to_ieee(seen_short), Some(seen_ieee));

        let tcr = UpdateDeviceCommand {
            device_ieee: seen_ieee,
            device_short: seen_short,
            status: UpdateDeviceStatus::TrustCenterRejoin,
        };
        let mut tcr_aps = ApsHeader::command(2, false, false).encode();
        tcr_aps.extend_from_slice(&tcr.encode());
        let tcr_rx = wrap_device_spinel_data(
            0x1A62,
            router_short,
            router_ieee,
            &TEST_NWK_KEY,
            2,
            NwkFrameType::Data,
            &tcr_aps,
        );
        assert_eq!(
            host.handle_spinel_rx(&tcr_rx, 2_000).unwrap(),
            HostEvent::UpdateDevice(tcr)
        );
        assert!(
            host.tick(2_000).is_empty(),
            "TrustCenterRejoin without provisioned link key must not receive NWK key when Permit-Join is closed"
        );

        // 3. Authenticated StandardUnsecuredJoin (Permit-Join OPEN) MUST reset incoming NWK & APS
        //    frame counters for that device so a power-cycled / re-paired device is NOT locked out!
        host.restore_incoming_aps_frame_counters(&[(seen_ieee, 99)]);
        host.permit_join(60, 3_000);
        let rejoin_unsec = UpdateDeviceCommand {
            device_ieee: seen_ieee,
            device_short: seen_short,
            status: UpdateDeviceStatus::StandardUnsecuredJoin,
        };
        let mut rj_aps = ApsHeader::command(3, false, false).encode();
        rj_aps.extend_from_slice(&rejoin_unsec.encode());
        let rj_rx = wrap_device_spinel_data(
            0x1A62,
            router_short,
            router_ieee,
            &TEST_NWK_KEY,
            3,
            NwkFrameType::Data,
            &rj_aps,
        );
        host.handle_spinel_rx(&rj_rx, 3_500).unwrap();
        assert_eq!(host.tick(3_500).len(), 1);
        assert!(
            !host
                .export_incoming_frame_counters()
                .iter()
                .any(|&(ieee, _)| ieee == seen_ieee),
            "NWK frame counter must be cleared on authenticated StandardUnsecuredJoin"
        );
        assert!(
            !host
                .export_incoming_aps_frame_counters()
                .iter()
                .any(|&(ieee, _)| ieee == seen_ieee),
            "APS frame counter must be cleared on authenticated StandardUnsecuredJoin"
        );

        // Device can now immediately send NWK frame_counter = 1 without ReplayDetected!
        let fresh_rx = wrap_device_spinel_data(
            0x1A62,
            seen_short,
            seen_ieee,
            &TEST_NWK_KEY,
            1,
            NwkFrameType::Data,
            &annce_aps,
        );
        assert_eq!(
            host.handle_spinel_rx(&fresh_rx, 4_000).unwrap(),
            HostEvent::DeviceAnnounced(annce)
        );
    }

    #[test]
    fn aps_anti_replay_no_well_known_downgrade_require_security_and_counter_restore() {
        let mut cfg = ZigbeeHostConfig::new(0x1A62, COORD_IEEE, TEST_NWK_KEY, 15);
        cfg.initial_aps_frame_counter = 420;
        let mut host = ZigbeeHost::new(cfg);
        assert_eq!(host.aps_frame_counter(), 420);

        let dev_short = 0x5555u16;
        let dev_ieee = DEVICE_IEEE;
        let install_code: [u8; 18] = [
            0x83, 0xFE, 0xD3, 0x40, 0x7A, 0x93, 0x97, 0x23, 0xA5, 0xC6, 0x39, 0xB2, 0x69, 0x16,
            0xD5, 0x05, 0xC3, 0xB5,
        ];
        let unique_key = host.register_install_code(dev_ieee, &install_code).unwrap();
        let new_tclk = [0x77u8; 16];
        host.register_pending_tclk(dev_ieee, new_tclk);

        // 1. Unencrypted Request-Key MUST be rejected with SecurityNotEnabled.
        //    (Verify-Key is allowed with NWK security only per Zigbee PRO r22 §4.6.3.7.1 / BDB §10.2.5.)
        let req_cmd = RequestKeyCommand::trust_center_link_key();
        let mut plain_req = ApsHeader::command(1, false, false).encode();
        plain_req.extend_from_slice(&req_cmd.encode());
        let plain_req_rx = wrap_device_spinel_data(
            0x1A62,
            dev_short,
            dev_ieee,
            &TEST_NWK_KEY,
            1,
            NwkFrameType::Data,
            &plain_req,
        );
        assert_eq!(
            host.handle_spinel_rx(&plain_req_rx, 1_000),
            Err(HostError::ApsZcl(ApsZclError::SecurityNotEnabled))
        );

        // Unencrypted Update-Device from a router with a provisioned key MUST be rejected!
        let upd = UpdateDeviceCommand {
            device_ieee: 0x0015_8D00_9999_0001,
            device_short: 0x8888,
            status: UpdateDeviceStatus::StandardUnsecuredJoin,
        };
        let mut plain_upd = ApsHeader::command(3, false, false).encode();
        plain_upd.extend_from_slice(&upd.encode());
        let plain_upd_rx = wrap_device_spinel_data(
            0x1A62,
            dev_short,
            dev_ieee,
            &TEST_NWK_KEY,
            3,
            NwkFrameType::Data,
            &plain_upd,
        );
        assert_eq!(
            host.handle_spinel_rx(&plain_upd_rx, 1_200),
            Err(HostError::ApsZcl(ApsZclError::SecurityNotEnabled))
        );

        // 2. Downgrade attack: Request-Key encrypted with ZIGBEE_ALLIANCE_09_KEY instead of
        //    the device's provisioned unique_key MUST fail with AuthFailed (no fallback!).
        let downgrade_aps = encrypt_aps_cmd_for_test(
            4,
            10,
            dev_ieee,
            true,
            &ZIGBEE_ALLIANCE_09_KEY,
            &req_cmd.encode(),
        );
        let downgrade_rx = wrap_device_spinel_data(
            0x1A62,
            dev_short,
            dev_ieee,
            &TEST_NWK_KEY,
            4,
            NwkFrameType::Data,
            &downgrade_aps,
        );
        assert_eq!(
            host.handle_spinel_rx(&downgrade_rx, 1_300),
            Err(HostError::ApsZcl(ApsZclError::Crypto(CcmError::AuthFailed)))
        );

        // 3. Valid APS-encrypted Request-Key with aps_fc = 10 succeeds and advances outgoing aps_frame_counter (420 -> 421).
        let valid_aps =
            encrypt_aps_cmd_for_test(5, 10, dev_ieee, true, &unique_key, &req_cmd.encode());
        let valid_rx = wrap_device_spinel_data(
            0x1A62,
            dev_short,
            dev_ieee,
            &TEST_NWK_KEY,
            5,
            NwkFrameType::Data,
            &valid_aps,
        );
        assert_eq!(
            host.handle_spinel_rx(&valid_rx, 1_400).unwrap(),
            HostEvent::TclkRequested {
                src_addr: dev_short,
                device_ieee: dev_ieee,
            }
        );
        assert_eq!(host.aps_frame_counter(), 421);
        let tk_frames = host.tick(1_400);
        assert_eq!(tk_frames.len(), 1);
        let tk_mac = parse_frame(decode_spinel_frame(&tk_frames[0]).unwrap().payload).unwrap();
        let tk_nwk = decrypt_nwk_frame(tk_mac.payload, &TEST_NWK_KEY, None).unwrap();
        let (_, emitted_aps_fc, _) =
            parse_transport_link_key_aps(&tk_nwk.payload, &unique_key, Some(COORD_IEEE)).unwrap();
        assert_eq!(emitted_aps_fc, 420);

        // 4. APS Anti-Replay: fresh NWK counter (6) carrying replayed APS counter (10) MUST be rejected!
        let replay_aps_rx = wrap_device_spinel_data(
            0x1A62,
            dev_short,
            dev_ieee,
            &TEST_NWK_KEY,
            6,
            NwkFrameType::Data,
            &valid_aps,
        );
        assert_eq!(
            host.handle_spinel_rx(&replay_aps_rx, 1_500),
            Err(HostError::ApsZcl(ApsZclError::ReplayDetected))
        );

        // Export & restore incoming APS frame counters across simulated restart.
        let exported_aps = host.export_incoming_aps_frame_counters();
        assert_eq!(exported_aps, vec![(dev_ieee, 10)]);
        let mut cfg2 = ZigbeeHostConfig::new(0x1A62, COORD_IEEE, TEST_NWK_KEY, 15);
        cfg2.initial_aps_frame_counter = host.aps_frame_counter();
        let mut restarted = ZigbeeHost::new(cfg2);
        restarted
            .register_install_code(dev_ieee, &install_code)
            .unwrap();
        restarted.restore_incoming_aps_frame_counters(&exported_aps);
        assert_eq!(restarted.aps_frame_counter(), 421);
        assert_eq!(restarted.export_incoming_aps_frame_counters(), exported_aps);
        let replay_after_restart = wrap_device_spinel_data(
            0x1A62,
            dev_short,
            dev_ieee,
            &TEST_NWK_KEY,
            1,
            NwkFrameType::Data,
            &valid_aps,
        );
        assert_eq!(
            restarted.handle_spinel_rx(&replay_after_restart, 2_000),
            Err(HostError::ApsZcl(ApsZclError::ReplayDetected))
        );
    }

    #[test]
    fn error_source_chains_and_display_formatting_for_wrapped_errors() {
        use ieee802154_core::frame::FrameError;
        use ieee802154_core::spinel::SpinelError;
        use std::error::Error as StdError;

        let nwk_crypto = NwkError::Crypto(CcmError::AuthFailed);
        assert!(StdError::source(&nwk_crypto).is_some());
        assert!(nwk_crypto
            .to_string()
            .contains(&CcmError::AuthFailed.to_string()));

        let aps_crypto = ApsZclError::Crypto(CcmError::AuthFailed);
        assert!(StdError::source(&aps_crypto).is_some());
        assert!(aps_crypto
            .to_string()
            .contains(&CcmError::AuthFailed.to_string()));

        let host_spinel = HostError::Spinel(SpinelError::InvalidFcs);
        assert!(StdError::source(&host_spinel).is_some());
        assert!(host_spinel
            .to_string()
            .contains(&SpinelError::InvalidFcs.to_string()));

        let host_frame = HostError::Frame(FrameError::InvalidFcs);
        assert!(StdError::source(&host_frame).is_some());
        assert!(host_frame
            .to_string()
            .contains(&FrameError::InvalidFcs.to_string()));
    }

    #[test]
    fn mgmt_permit_joining_req_indirect_data_request_pop_nwk_leave_and_le_laddr() {
        let cfg = ZigbeeHostConfig::new(0x1A62, COORD_IEEE, TEST_NWK_KEY, 15);
        let mut host = ZigbeeHost::new(cfg);

        // 1. init_spinel_frames emits Mac154Laddr in Spinel EUI-64 big-endian byte order.
        let init = host.init_spinel_frames();
        let laddr_frame = decode_spinel_frame(&init[3]).unwrap();
        assert_eq!(laddr_frame.prop, Some(SpinelProp::Mac154Laddr));
        assert_eq!(laddr_frame.payload, &COORD_IEEE.to_be_bytes());

        // 2. ZDO Mgmt_Permit_Joining_req (0x0036) codec & permit_join_with_broadcast.
        let pj_payload = build_zdo_mgmt_permit_joining_req(0x42, 120, true);
        assert_eq!(pj_payload, vec![0x42, 120, 1]);
        assert_eq!(
            parse_zdo_mgmt_permit_joining_req(&pj_payload).unwrap(),
            (0x42, 120, true)
        );

        let pj_spinel = host.permit_join_with_broadcast(60, 1_000).unwrap();
        assert!(host.is_permit_join_open(1_000));
        assert!(host.is_permit_join_open(60_000_999));
        assert!(!host.is_permit_join_open(60_001_000));
        let pj_sp = decode_spinel_frame(&pj_spinel).unwrap();
        assert_eq!(pj_sp.header.iid, Iid::Zigbee);
        let pj_mac = parse_frame(pj_sp.payload).unwrap();
        assert_eq!(pj_mac.prefix.dst_addr, Addr::Short(0xFFFF));
        let pj_nwk = decrypt_nwk_frame(pj_mac.payload, &TEST_NWK_KEY, None).unwrap();
        assert_eq!(pj_nwk.header.dst_addr, 0xFFFC);
        let (pj_aps, pj_aps_len) = ApsHeader::parse(&pj_nwk.payload).unwrap();
        assert_eq!(pj_aps.profile_id, Some(PROFILE_ZDO));
        assert_eq!(pj_aps.cluster_id, Some(ZDO_CLUSTER_MGMT_PERMIT_JOINING_REQ));
        let (_, dur, tc_sig) =
            parse_zdo_mgmt_permit_joining_req(&pj_nwk.payload[pj_aps_len..]).unwrap();
        assert_eq!(dur, 60);
        assert!(tc_sig);

        // 3. MAC Data Request (0x04) pops queued indirect TX frames FIFO.
        let child_ieee = DEVICE_IEEE;
        let psdu1 = vec![0x41, 0x88, 0x01, 0xAA, 0xBB];
        let psdu2 = vec![0x41, 0x88, 0x02, 0xCC, 0xDD];
        host.enqueue_indirect_tx(child_ieee, psdu1.clone());
        host.enqueue_indirect_tx(child_ieee, psdu2.clone());

        let build_data_req = |src_ieee: u64, seq: u8| -> Vec<u8> {
            let builder = FrameBuilder {
                fcf: FrameControl {
                    frame_type: FrameType::MacCommand,
                    security_enabled: false,
                    frame_pending: false,
                    ack_request: true,
                    pan_id_compression: true,
                    seq_num_suppression: false,
                    ie_present: false,
                    dst_addr_mode: AddrMode::Short,
                    frame_version: FrameVersion::Ieee2003,
                    src_addr_mode: AddrMode::Extended,
                },
                seq_num: Some(seq),
                dst_pan_id: Some(0x1A62),
                dst_addr: Addr::Short(COORDINATOR_SHORT_ADDR),
                src_pan_id: None,
                src_addr: Addr::Extended(src_ieee),
                aux_security: None,
                header_ies: &[],
                payload: &[MAC_CMD_DATA_REQUEST],
            };
            let mut psdu = [0u8; MAX_PSDU_LEN];
            let len = build_frame(&builder, &mut psdu).unwrap();
            let sp = SpinelFrame {
                header: SpinelHeader::new(Iid::Zigbee, 0),
                cmd: SpinelCmd::PropValueIs,
                prop: Some(SpinelProp::StreamRaw),
                payload: &psdu[..len],
            };
            let mut raw = vec![0u8; len + 16];
            let sp_len = encode_spinel_frame(&sp, &mut raw).unwrap();
            raw.truncate(sp_len);
            raw
        };

        let poll1 = build_data_req(child_ieee, 1);
        assert_eq!(
            host.handle_spinel_rx(&poll1, 2_000).unwrap(),
            HostEvent::IndirectPoll {
                device_ieee: child_ieee,
                frame_sent: true,
            }
        );
        let tx1 = host.tick(2_000);
        assert_eq!(tx1.len(), 1);
        let mut expected_psdu1 = psdu1.clone();
        expected_psdu1[0] |= 1 << 4; // FPB=1 patched because psdu2 is still pending
        let fcs1 = ieee802154_core::crc::ieee802154_fcs(&expected_psdu1[..3]);
        expected_psdu1[3..5].copy_from_slice(&fcs1.to_le_bytes());
        assert_eq!(
            decode_spinel_frame(&tx1[0]).unwrap().payload,
            expected_psdu1.as_slice()
        );

        let poll2 = build_data_req(child_ieee, 2);
        assert_eq!(
            host.handle_spinel_rx(&poll2, 2_100).unwrap(),
            HostEvent::IndirectPoll {
                device_ieee: child_ieee,
                frame_sent: true,
            }
        );
        let tx2 = host.tick(2_100);
        assert_eq!(tx2.len(), 2);
        assert_eq!(
            decode_spinel_frame(&tx2[0]).unwrap().payload,
            psdu2.as_slice()
        );
        let rm_ext = decode_spinel_frame(&tx2[1]).unwrap();
        assert_eq!(rm_ext.cmd, SpinelCmd::PropValueRemove);
        assert_eq!(rm_ext.prop, Some(SpinelProp::MacSrcMatchExtEntries));
        assert_eq!(rm_ext.payload, &child_ieee.to_be_bytes());

        // Queue now empty -> frame_sent = false, no TX emitted.
        let poll3 = build_data_req(child_ieee, 3);
        assert_eq!(
            host.handle_spinel_rx(&poll3, 2_200).unwrap(),
            HostEvent::IndirectPoll {
                device_ieee: child_ieee,
                frame_sent: false,
            }
        );
        assert!(host.tick(2_200).is_empty());

        // 4. NWK Leave (0x04) codec & incoming NWK Leave handling -> HostEvent::DeviceLeft + state purge.
        let leave = LeaveCmd {
            remove_children: true,
            request: false,
            rejoin: false,
        };
        let leave_wire = build_leave_cmd(&leave);
        assert_eq!(leave_wire, [NWK_CMD_LEAVE, 0x80]);
        assert_eq!(parse_leave_cmd(&leave_wire).unwrap(), leave);

        let leave_rejoin = LeaveCmd {
            remove_children: false,
            request: true,
            rejoin: true,
        };
        assert_eq!(
            parse_leave_cmd(&build_leave_cmd(&leave_rejoin)).unwrap(),
            leave_rejoin
        );

        let leaving_short = 0x6666u16;
        let leaving_ieee = 0x0015_8D00_6666_0001u64;
        host.register_pending_tclk(leaving_ieee, [0x55; 16]);
        let leave_rx = wrap_device_spinel_data(
            0x1A62,
            leaving_short,
            leaving_ieee,
            &TEST_NWK_KEY,
            1,
            NwkFrameType::Command,
            &leave_wire,
        );
        assert_eq!(
            host.handle_spinel_rx(&leave_rx, 3_000).unwrap(),
            HostEvent::DeviceLeft {
                short_addr: leaving_short,
                ieee: leaving_ieee,
            }
        );
        assert_eq!(host.short_to_ieee(leaving_short), None);
        assert!(!host
            .export_incoming_frame_counters()
            .iter()
            .any(|&(ieee, _)| ieee == leaving_ieee));
    }

    #[test]
    fn pending_on_off_overflow_spill_and_tombstone_reuse() {
        let mut shaper = StormShaper::new(StormShaperConfig::default());
        // Group 1 has 40 bulbs (> 32 inline capacity of PendingOnOffMap -> triggers overflow spill).
        shaper.register_group(0x2001, 0x3001u16..=0x3028);

        // Cancel & re-insert inside the inline table first (exercises tombstone path).
        shaper.update_light_state_at(0x3001, false, 0);
        assert!(shaper.enqueue_light_on_off(0x3001, true, 1_000));
        assert!(!shaper.enqueue_light_on_off(0x3001, false, 2_000)); // tombstones 0x3001
        assert!(shaper.enqueue_light_on_off(0x3001, true, 3_000)); // reuses tombstone

        // Enqueue all 40 bulbs ON -> spills past 32 into FxHashMap overflow.
        for addr in 0x3002u16..=0x3028 {
            assert!(shaper.enqueue_light_on_off(addr, true, 4_000));
        }
        // Duplicate update while in overflow mode.
        assert!(shaper.enqueue_light_on_off(0x3010, true, 5_000));

        let txs = shaper.tick(120_000);
        assert_eq!(
            txs,
            vec![ScheduledTx::GroupcastOnOff {
                group_id: 0x2001,
                on: true,
            }]
        );

        // After drain, inline fast path works cleanly again for a normal burst.
        shaper.register_group(0x2002, 0x4001u16..=0x400A);
        for addr in 0x4001u16..=0x400A {
            assert!(shaper.enqueue_light_on_off(addr, false, 200_000));
        }
        let txs2 = shaper.tick(320_000);
        assert_eq!(
            txs2,
            vec![ScheduledTx::GroupcastOnOff {
                group_id: 0x2002,
                on: false,
            }]
        );
    }

    #[test]
    fn decrypt_aps_command_payload_bounds_and_source_ieee_mismatch() {
        use crate::aps_zcl::decrypt_aps_command_payload;

        let link_key = *b"TestApsLinkKey01";
        let frame = encrypt_aps_cmd_for_test(
            1,
            42,
            DEVICE_IEEE,
            true,
            &link_key,
            &[APS_CMD_REQUEST_KEY, REQUEST_KEY_TYPE_TC_LINK_KEY],
        );

        // Out-of-bounds `aps_hdr_len` must return TooShort without panicking.
        assert_eq!(
            decrypt_aps_command_payload(&frame, frame.len() + 1, &link_key, Some(DEVICE_IEEE)),
            Err(ApsZclError::TooShort)
        );

        // `aad_len > 23` (aps_hdr_len=12 + aux_crypto_len=13 = 25 > 23) must return BufferTooSmall.
        let mut padded = vec![0u8; 10];
        padded.extend_from_slice(&frame);
        assert_eq!(
            decrypt_aps_command_payload(&padded, 12, &link_key, Some(DEVICE_IEEE)),
            Err(ApsZclError::BufferTooSmall)
        );

        // Mismatched `aux.source_ieee != fallback_src_ieee` must be rejected with AuthFailed.
        assert_eq!(
            decrypt_aps_command_payload(&frame, 2, &link_key, Some(DEVICE_IEEE ^ 1)),
            Err(ApsZclError::Crypto(CcmError::AuthFailed))
        );

        // Matching `aux.source_ieee == fallback_src_ieee` succeeds.
        let (fc, pt) =
            decrypt_aps_command_payload(&frame, 2, &link_key, Some(DEVICE_IEEE)).unwrap();
        assert_eq!(fc, 42);
        assert_eq!(pt, vec![APS_CMD_REQUEST_KEY, REQUEST_KEY_TYPE_TC_LINK_KEY]);
    }

    #[test]
    fn transport_key_commands_redact_keys_in_debug() {
        let tk = TransportKeyCommand {
            network_key: [0xAB; 16],
            key_seq_num: 3,
            dst_ieee: DEVICE_IEEE,
            src_ieee: COORD_IEEE,
        };
        let tk_dbg = format!("{tk:?}");
        assert!(tk_dbg.contains("[REDACTED]"));
        assert!(!tk_dbg.contains("171")); // 0xAB in decimal

        let tlk = TransportLinkKeyCommand {
            link_key: [0xCD; 16],
            dst_ieee: DEVICE_IEEE,
            src_ieee: COORD_IEEE,
        };
        let tlk_dbg = format!("{tlk:?}");
        assert!(tlk_dbg.contains("[REDACTED]"));
        assert!(!tlk_dbg.contains("205")); // 0xCD in decimal
    }

    #[test]
    fn nwk_header_rejects_more_than_255_source_route_relays() {
        let mut fcf = NwkFrameControl::data_secured();
        fcf.source_route = true;
        let hdr = NwkHeader {
            frame_ctrl: fcf,
            dst_addr: 0x1234,
            src_addr: 0x0000,
            radius: 30,
            seq_num: 1,
            dst_ieee: None,
            src_ieee: None,
            multicast_ctrl: None,
            source_route: Some(SourceRouteSubframe {
                relay_index: 0,
                relays: vec![0x1000; 256],
            }),
        };
        let mut buf = vec![0u8; hdr.encoded_len() + 16];
        assert_eq!(hdr.try_encode_into(&mut buf), Err(NwkError::BufferTooSmall));
    }

    #[test]
    fn pending_on_off_remove_full_clear_resets_tombstones_and_small_group_list_canonical_eq() {
        use crate::storm_shaper::{PendingOnOffMap, SmallGroupList};

        // Inserting and removing the sole element >32 times must reset tombstones every time
        // and never spill to overflow.
        let mut map = PendingOnOffMap::default();
        for addr in 0x1000u16..0x1030 {
            assert!(!map.insert(addr, true));
            map.remove(addr);
            assert_eq!(map.active_len, 0);
            assert_eq!(map.occupied_len, 0);
            assert!(map.overflow.is_empty());
            assert!(map.states.iter().all(|&s| s == 0));
        }

        // SmallGroupList::retain_not must zero trailing unused slots so derived PartialEq is canonical.
        let mut a = SmallGroupList::default();
        a.push(1);
        a.push(2);
        a.push(3);
        a.retain_not(2);

        let mut b = SmallGroupList::default();
        b.push(1);
        b.push(3);
        assert_eq!(a, b);
    }

    #[test]
    fn spoofed_mac_src_addr_cannot_poison_short_to_ieee() {
        let pan_id = 0x1A62;
        let cfg = ZigbeeHostConfig::new(pan_id, COORD_IEEE, TEST_NWK_KEY, 15);
        let mut host = ZigbeeHost::new(cfg);

        let victim_short = 0x2001u16;
        let victim_ieee = 0x0015_8D00_0000_2001u64;
        let attacker_short = 0x2002u16;
        let attacker_ieee = 0x0015_8D00_0000_2002u64;

        // First, victim legitimately establishes its short_to_ieee binding (mac_src == nwk.src_addr).
        let victim_aps = build_aps_ack(&ApsHeader::unicast_ha(1, 1, CLUSTER_ON_OFF, 1, true));
        let victim_frame = wrap_device_spinel_data(
            pan_id,
            victim_short,
            victim_ieee,
            &TEST_NWK_KEY,
            1,
            NwkFrameType::Data,
            &victim_aps,
        );
        host.handle_spinel_rx(&victim_frame, 1000).unwrap();
        assert_eq!(host.short_to_ieee(victim_short), Some(victim_ieee));

        // Attacker crafts a valid NWK frame with nwk.src_addr = attacker_short and
        // aux.source_ieee = attacker_ieee, but spoofs the unauthenticated MAC header
        // src_addr = victim_short (and also tests spoofing COORDINATOR_SHORT_ADDR).
        for spoofed_mac_src in [victim_short, COORDINATOR_SHORT_ADDR] {
            let nwk_hdr = NwkHeader {
                frame_ctrl: NwkFrameControl::data_secured(),
                dst_addr: COORDINATOR_SHORT_ADDR,
                src_addr: attacker_short,
                radius: 10,
                seq_num: 43,
                dst_ieee: None,
                src_ieee: None,
                multicast_ctrl: None,
                source_route: None,
            };
            let fc = if spoofed_mac_src == victim_short {
                10
            } else {
                11
            };
            let aux = NwkAuxSecHeader::network_key(fc, attacker_ieee, 0);
            let enc_nwk = encrypt_nwk_frame(&nwk_hdr, &aux, &victim_aps, &TEST_NWK_KEY).unwrap();

            let mac_builder = FrameBuilder {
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
                seq_num: Some(8),
                dst_pan_id: Some(pan_id),
                dst_addr: Addr::Short(COORDINATOR_SHORT_ADDR),
                src_pan_id: None,
                src_addr: Addr::Short(spoofed_mac_src),
                aux_security: None,
                header_ies: &[],
                payload: &enc_nwk,
            };
            let mut psdu = [0u8; MAX_PSDU_LEN];
            let psdu_len = build_frame(&mac_builder, &mut psdu).unwrap();
            let sp = SpinelFrame {
                header: SpinelHeader::new(Iid::Zigbee, 0),
                cmd: SpinelCmd::PropValueIs,
                prop: Some(SpinelProp::StreamRaw),
                payload: &psdu[..psdu_len],
            };
            let mut raw = vec![0u8; psdu_len + 16];
            let sp_len = encode_spinel_frame(&sp, &mut raw).unwrap();
            raw.truncate(sp_len);

            host.handle_spinel_rx(&raw, 2000).unwrap();
        }

        // Victim's short_to_ieee entry must remain intact, and coordinator short addr must not be poisoned.
        assert_eq!(host.short_to_ieee(victim_short), Some(victim_ieee));
        assert_eq!(host.short_to_ieee(COORDINATOR_SHORT_ADDR), None);
    }

    #[test]
    fn broadcast_or_reserved_src_addr_cannot_poison_short_to_ieee() {
        let pan_id = 0x1A62;
        let cfg = ZigbeeHostConfig::new(pan_id, COORD_IEEE, TEST_NWK_KEY, 15);
        let mut host = ZigbeeHost::new(cfg);

        let sender_ieee = 0x0015_8D00_0000_BEEFu64;
        let aps = build_aps_ack(&ApsHeader::unicast_ha(1, 1, CLUSTER_ON_OFF, 1, true));

        for (idx, reserved_addr) in [0xFFF8u16, 0xFFFC, 0xFFFD, 0xFFFF].into_iter().enumerate() {
            let fc = (idx as u32) + 1;
            // Test both paths: mac_src == src_addr with aux.source_ieee AND nwk_header.src_ieee.
            let mut nwk_fcf = NwkFrameControl::data_secured();
            nwk_fcf.src_ieee = true;
            let nwk_hdr = NwkHeader {
                frame_ctrl: nwk_fcf,
                dst_addr: COORDINATOR_SHORT_ADDR,
                src_addr: reserved_addr,
                radius: 10,
                seq_num: fc as u8,
                dst_ieee: None,
                src_ieee: Some(sender_ieee),
                multicast_ctrl: None,
                source_route: None,
            };
            let aux = NwkAuxSecHeader::network_key(fc, sender_ieee, 0);
            let enc_nwk = encrypt_nwk_frame(&nwk_hdr, &aux, &aps, &TEST_NWK_KEY).unwrap();
            let raw = wrap_raw_nwk_spinel(pan_id, reserved_addr, &enc_nwk);

            host.handle_spinel_rx(&raw, 1000).unwrap();
            assert_eq!(
                host.short_to_ieee(reserved_addr),
                None,
                "reserved/broadcast short addr 0x{reserved_addr:04X} must not be inserted into short_to_ieee"
            );
        }
    }

    #[test]
    fn aps_command_error_emits_no_aps_ack_and_reserved_src_never_acks() {
        use ieee802154_core::aes_ccm::{ccm_star_encrypt, SecurityLevel};

        let pan_id = 0x1A62;
        let cfg = ZigbeeHostConfig::new(pan_id, COORD_IEEE, TEST_NWK_KEY, 15);
        let mut host = ZigbeeHost::new(cfg);

        let dev_short = 0x2222u16;
        let dev_ieee = 0x0015_8D00_0000_2222u64;
        let pending_tclk = [0x5Au8; 16];
        host.register_pending_tclk(dev_ieee, pending_tclk);

        let encrypt_aps_cmd_ack_req = |aps_counter: u8, aps_fc: u32, plaintext: &[u8]| -> Vec<u8> {
            let aps_hdr = ApsHeader::command(aps_counter, true, true).encode();
            let aux = NwkAuxSecHeader {
                key_type: ZigbeeKeyType::DataKey,
                extended_nonce: true,
                sec_ctrl_upper: 0,
                frame_counter: aps_fc,
                source_ieee: Some(dev_ieee),
                key_seq_num: None,
            };
            let mut aad = Vec::with_capacity(aps_hdr.len() + aux.encoded_len());
            aad.extend_from_slice(&aps_hdr);
            aad.extend_from_slice(&aux.encode_crypto());
            let mut ct = plaintext.to_vec();
            let nonce = build_zigbee_nonce(dev_ieee, aps_fc, aux.sec_ctrl_crypto());
            let mut mic = [0u8; 4];
            ccm_star_encrypt(
                &ZIGBEE_ALLIANCE_09_KEY,
                &nonce,
                &aad,
                &mut ct,
                SecurityLevel::EncMic32,
                &mut mic,
            )
            .unwrap();
            let mut out = aps_hdr;
            out.extend_from_slice(&aux.encode_wire());
            out.extend_from_slice(&ct);
            out.extend_from_slice(&mic);
            out
        };

        let req_key_payload = RequestKeyCommand::trust_center_link_key().encode();

        // 1. Tampered APS Command with ack_request = true -> Err(AuthFailed) and NO APS ACK queued.
        let mut tampered_aps = encrypt_aps_cmd_ack_req(0x11, 10, &req_key_payload);
        *tampered_aps.last_mut().unwrap() ^= 0x01;
        let tampered_frame = wrap_device_spinel_data(
            pan_id,
            dev_short,
            dev_ieee,
            &TEST_NWK_KEY,
            1,
            NwkFrameType::Data,
            &tampered_aps,
        );
        assert_eq!(
            host.handle_spinel_rx(&tampered_frame, 1_000),
            Err(HostError::ApsZcl(ApsZclError::Crypto(CcmError::AuthFailed)))
        );
        assert!(
            host.tick(1_000).is_empty(),
            "tampered APS Command must not emit an APS ACK"
        );

        // 2. Unsecured Request-Key APS Command with ack_request = true -> Err(SecurityNotEnabled) and NO APS ACK queued.
        let mut unsec_aps = ApsHeader::command(0x12, false, true).encode();
        unsec_aps.extend_from_slice(&req_key_payload);
        let unsec_frame = wrap_device_spinel_data(
            pan_id,
            dev_short,
            dev_ieee,
            &TEST_NWK_KEY,
            2,
            NwkFrameType::Data,
            &unsec_aps,
        );
        assert_eq!(
            host.handle_spinel_rx(&unsec_frame, 2_000),
            Err(HostError::ApsZcl(ApsZclError::SecurityNotEnabled))
        );
        assert!(
            host.tick(2_000).is_empty(),
            "unsecured APS Command must not emit an APS ACK"
        );

        // 3. Valid APS Command with ack_request = true -> Ok(TclkRequested) and emits APS ACK + Transport-Key.
        let valid_aps = encrypt_aps_cmd_ack_req(0x13, 20, &req_key_payload);
        let valid_frame = wrap_device_spinel_data(
            pan_id,
            dev_short,
            dev_ieee,
            &TEST_NWK_KEY,
            3,
            NwkFrameType::Data,
            &valid_aps,
        );
        assert_eq!(
            host.handle_spinel_rx(&valid_frame, 3_000),
            Ok(HostEvent::TclkRequested {
                src_addr: dev_short,
                device_ieee: dev_ieee,
            })
        );
        let tx = host.tick(3_000);
        assert_eq!(
            tx.len(),
            2,
            "valid APS Command with ack_request=true must emit APS ACK and Transport-Key"
        );
        // Verify first emitted frame is the APS ACK for counter 0x13.
        let sp = decode_spinel_frame(&tx[0]).unwrap();
        let mac = parse_frame(sp.payload).unwrap();
        let nwk = decrypt_nwk_frame(mac.payload, &TEST_NWK_KEY, None).unwrap();
        let ack = parse_aps_ack(&nwk.payload).unwrap();
        assert_eq!(ack.aps_counter, 0x13);
        assert!(ack.ack_format);

        // 4. Replayed APS Command (same APS frame counter 20) with ack_request = true -> Err(ReplayDetected) and NO APS ACK queued.
        let replayed_frame = wrap_device_spinel_data(
            pan_id,
            dev_short,
            dev_ieee,
            &TEST_NWK_KEY,
            4,
            NwkFrameType::Data,
            &valid_aps,
        );
        assert_eq!(
            host.handle_spinel_rx(&replayed_frame, 4_000),
            Err(HostError::ApsZcl(ApsZclError::ReplayDetected))
        );
        assert!(
            host.tick(4_000).is_empty(),
            "replayed APS Command must not emit an APS ACK"
        );

        // 5. APS Data frame with ack_request = true from broadcast/reserved or coordinator src_addr must NOT emit APS ACK.
        let mut data_aps = ApsHeader::unicast_ha(1, 1, CLUSTER_ON_OFF, 0x44, true).encode();
        data_aps.extend_from_slice(&build_zcl_on_off(1, OnOffCmd::On));
        for (idx, bad_src) in [COORDINATOR_SHORT_ADDR, 0xFFF8, 0xFFFF]
            .into_iter()
            .enumerate()
        {
            let fc = 10 + (idx as u32);
            let nwk_hdr = NwkHeader {
                frame_ctrl: NwkFrameControl::data_secured(),
                dst_addr: COORDINATOR_SHORT_ADDR,
                src_addr: bad_src,
                radius: 10,
                seq_num: fc as u8,
                dst_ieee: None,
                src_ieee: None,
                multicast_ctrl: None,
                source_route: None,
            };
            let aux = NwkAuxSecHeader::network_key(fc, dev_ieee, 0);
            let enc_nwk = encrypt_nwk_frame(&nwk_hdr, &aux, &data_aps, &TEST_NWK_KEY).unwrap();
            let raw = wrap_raw_nwk_spinel(pan_id, bad_src, &enc_nwk);
            host.handle_spinel_rx(&raw, 5_000 + u64::from(fc)).unwrap();
            assert!(
                host.tick(5_000 + u64::from(fc)).is_empty(),
                "APS Data from invalid unicast src 0x{bad_src:04X} must not emit an APS ACK"
            );
        }
    }

    #[test]
    fn verification_sweep_read_attributes_response_triggers_corrective_unicast_off() {
        let cfg = ZigbeeHostConfig::new(0x1A62, COORD_IEEE, TEST_NWK_KEY, 15);
        let mut host = ZigbeeHost::new(cfg);

        // Register a 2-bulb group and enable the post-Groupcast verification sweep.
        host.register_group(0x0001, [0x1001, 0x1002]);
        host.set_verification_sweep(true, 150_000, 25_000);

        // Command both bulbs OFF inside the coalescing window -> collapses into 1 Groupcast.
        assert!(host.command_light_on_off(0x1001, false, 10_000));
        assert!(host.command_light_on_off(0x1002, false, 12_000));
        let gc_frames = host.tick(120_000);
        assert_eq!(gc_frames.len(), 1);
        assert_eq!(host.shaper_stats().coalesced_groupcasts, 1);
        assert_eq!(host.pending_verifications(), 2);

        // Advance past verification_delay_us (120_000 + 150_000 = 270_000) -> ReadAttributes probe for 0x1001.
        let probe1 = host.tick(275_000);
        assert_eq!(probe1.len(), 1);
        let sp = decode_spinel_frame(&probe1[0]).unwrap();
        let mac = parse_frame(sp.payload).unwrap();
        let nwk = decrypt_nwk_frame(mac.payload, &TEST_NWK_KEY, None).unwrap();
        let (aps, aps_len) = ApsHeader::parse(&nwk.payload).unwrap();
        assert_eq!(aps.cluster_id, Some(CLUSTER_ON_OFF));
        let (probe_zcl, attrs) = parse_zcl_read_attributes(&nwk.payload[aps_len..]).unwrap();
        assert_eq!(attrs, vec![ZCL_ATTR_ON_OFF]);

        // Bulb 0x1001 replies with ReadAttributesResponse(OnOff = true / still ON!).
        let mut rsp_aps = ApsHeader::unicast_ha(1, 1, CLUSTER_ON_OFF, 0x20, false).encode();
        rsp_aps.extend_from_slice(&build_zcl_read_attributes_response(
            probe_zcl.tsn,
            &[ReadAttributeStatusRecord {
                attr_id: ZCL_ATTR_ON_OFF,
                status: ZCL_STATUS_SUCCESS,
                value: Some(ZclValue::Bool(true)),
            }],
        ));
        let rsp_spinel = wrap_device_spinel_data(
            0x1A62,
            0x1001,
            DEVICE_IEEE,
            &TEST_NWK_KEY,
            1,
            NwkFrameType::Data,
            &rsp_aps,
        );
        let ev = host.handle_spinel_rx(&rsp_spinel, 280_000).unwrap();
        assert!(matches!(
            ev,
            HostEvent::ReadAttributesResponse {
                src_addr: 0x1001,
                cluster_id: CLUSTER_ON_OFF,
                ..
            }
        ));
        assert_eq!(host.shaper_stats().verification_retries_enqueued, 1);
        assert_eq!(host.pending_verifications(), 1);

        // Bulb 0x1002 replies with ReadAttributesResponse(OnOff = false / already OFF) -> no retry!
        let mut rsp2_aps = ApsHeader::unicast_ha(1, 1, CLUSTER_ON_OFF, 0x21, false).encode();
        rsp2_aps.extend_from_slice(&build_zcl_read_attributes_response(
            probe_zcl.tsn.wrapping_add(1),
            &[ReadAttributeStatusRecord {
                attr_id: ZCL_ATTR_ON_OFF,
                status: ZCL_STATUS_SUCCESS,
                value: Some(ZclValue::Bool(false)),
            }],
        ));
        let rsp2_spinel = wrap_device_spinel_data(
            0x1A62,
            0x1002,
            DEVICE_IEEE + 1,
            &TEST_NWK_KEY,
            1,
            NwkFrameType::Data,
            &rsp2_aps,
        );
        host.handle_spinel_rx(&rsp2_spinel, 285_000).unwrap();
        assert_eq!(host.shaper_stats().verification_retries_enqueued, 1);
        assert_eq!(host.pending_verifications(), 0);

        // Next paced tick (>= 20 ms after 275_000) emits the corrective unicast Off to 0x1001!
        let corrective = host.tick(300_000);
        assert_eq!(corrective.len(), 1);
        let c_sp = decode_spinel_frame(&corrective[0]).unwrap();
        let c_mac = parse_frame(c_sp.payload).unwrap();
        assert_eq!(c_mac.prefix.dst_addr, Addr::Short(0x1001));
        let c_nwk = decrypt_nwk_frame(c_mac.payload, &TEST_NWK_KEY, None).unwrap();
        let (c_aps, c_aps_len) = ApsHeader::parse(&c_nwk.payload).unwrap();
        assert_eq!(c_aps.delivery_mode, ApsDeliveryMode::Unicast);
        assert_eq!(c_aps.cluster_id, Some(CLUSTER_ON_OFF));
        let (_, on_off_cmd) = parse_zcl_on_off(&c_nwk.payload[c_aps_len..]).unwrap();
        assert_eq!(on_off_cmd, OnOffCmd::Off);
    }

    #[test]
    fn indirect_tx_expires_after_mac_transaction_persistence_time_and_clears_fpb() {
        assert_eq!(MAC_TRANSACTION_PERSISTENCE_TIME_US, 7_680_000);
        let cfg = ZigbeeHostConfig::new(0x1A62, COORD_IEEE, TEST_NWK_KEY, 15);
        let mut host = ZigbeeHost::new(cfg);

        let child_short: u16 = 0x4242;
        let child_ieee: u64 = DEVICE_IEEE;

        // Register child short <-> IEEE mapping via ZDO Device_annce.
        let annce = DeviceAnnce {
            tsn: 1,
            nwk_addr: child_short,
            ieee_addr: child_ieee,
            capability: 0b0000_0000, // RFD sleepy end device
        };
        let mut zdo_aps =
            ApsHeader::zdo(ApsDeliveryMode::Broadcast, ZDO_DEVICE_ANNCE, 1, false).encode();
        zdo_aps.extend_from_slice(&annce.encode());
        let annce_rx = wrap_device_spinel_data(
            0x1A62,
            child_short,
            child_ieee,
            &TEST_NWK_KEY,
            1,
            NwkFrameType::Data,
            &zdo_aps,
        );
        assert_eq!(
            host.handle_spinel_rx(&annce_rx, 100_000).unwrap(),
            HostEvent::DeviceAnnounced(annce)
        );
        assert_eq!(host.short_to_ieee(child_short), Some(child_ieee));

        let build_short_data_req = |src_short: u16, seq: u8| -> Vec<u8> {
            let builder = FrameBuilder {
                fcf: FrameControl {
                    frame_type: FrameType::MacCommand,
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
                dst_pan_id: Some(0x1A62),
                dst_addr: Addr::Short(COORDINATOR_SHORT_ADDR),
                src_pan_id: None,
                src_addr: Addr::Short(src_short),
                aux_security: None,
                header_ies: &[],
                payload: &[MAC_CMD_DATA_REQUEST],
            };
            let mut psdu = [0u8; MAX_PSDU_LEN];
            let len = build_frame(&builder, &mut psdu).unwrap();
            let sp = SpinelFrame {
                header: SpinelHeader::new(Iid::Zigbee, 0),
                cmd: SpinelCmd::PropValueIs,
                prop: Some(SpinelProp::StreamRaw),
                payload: &psdu[..len],
            };
            let mut raw = vec![0u8; len + 16];
            let sp_len = encode_spinel_frame(&sp, &mut raw).unwrap();
            raw.truncate(sp_len);
            raw
        };

        // 1. Entry polled BEFORE 7_680_000 us succeeds and delivers the PSDU.
        let t0: u64 = 1_000_000;
        let fresh_psdu = vec![0x41, 0x88, 0x11, 0xDE, 0xAD];
        host.enqueue_indirect_tx_at(child_ieee, fresh_psdu.clone(), t0);

        // Just before expiry (age = 7_679_999 us): tick must NOT expire it.
        assert!(host
            .tick(t0 + MAC_TRANSACTION_PERSISTENCE_TIME_US - 1)
            .is_empty());

        let poll_fresh = build_short_data_req(child_short, 1);
        assert_eq!(
            host.handle_spinel_rx(&poll_fresh, t0 + MAC_TRANSACTION_PERSISTENCE_TIME_US - 1)
                .unwrap(),
            HostEvent::IndirectPoll {
                device_ieee: child_ieee,
                frame_sent: true,
            }
        );
        let delivered = host.tick(t0 + MAC_TRANSACTION_PERSISTENCE_TIME_US - 1);
        assert_eq!(delivered.len(), 3);
        let del_sp = decode_spinel_frame(&delivered[0]).unwrap();
        assert_eq!(del_sp.cmd, SpinelCmd::PropValueSet);
        assert_eq!(del_sp.prop, Some(SpinelProp::StreamRaw));
        assert_eq!(del_sp.payload, fresh_psdu.as_slice());
        let del_rm_short = decode_spinel_frame(&delivered[1]).unwrap();
        assert_eq!(del_rm_short.cmd, SpinelCmd::PropValueRemove);
        assert_eq!(del_rm_short.prop, Some(SpinelProp::MacSrcMatchShortEntries));
        assert_eq!(del_rm_short.payload, &child_short.to_le_bytes());
        let del_rm_ext = decode_spinel_frame(&delivered[2]).unwrap();
        assert_eq!(del_rm_ext.cmd, SpinelCmd::PropValueRemove);
        assert_eq!(del_rm_ext.prop, Some(SpinelProp::MacSrcMatchExtEntries));
        assert_eq!(del_rm_ext.payload, &child_ieee.to_be_bytes());

        // 2. Entry unpolled past 7_680_000 us is purged by tick(now_us), emits
        //    PropValueRemove(MacSrcMatchShortEntries, child_short) (+ ext entry),
        //    and a later DataRequest does NOT deliver the ghost frame!
        let t1: u64 = 10_000_000;
        let stale_psdu = vec![0x41, 0x88, 0x22, 0xBA, 0xAD];
        host.enqueue_indirect_tx_at(child_ieee, stale_psdu, t1);

        let expired_frames = host.tick(t1 + MAC_TRANSACTION_PERSISTENCE_TIME_US);
        assert_eq!(expired_frames.len(), 2);

        let sp_short = decode_spinel_frame(&expired_frames[0]).unwrap();
        assert_eq!(sp_short.header.iid, Iid::Zigbee);
        assert_eq!(sp_short.cmd, SpinelCmd::PropValueRemove);
        assert_eq!(sp_short.prop, Some(SpinelProp::MacSrcMatchShortEntries));
        assert_eq!(sp_short.payload, &child_short.to_le_bytes());

        let sp_ext = decode_spinel_frame(&expired_frames[1]).unwrap();
        assert_eq!(sp_ext.header.iid, Iid::Zigbee);
        assert_eq!(sp_ext.cmd, SpinelCmd::PropValueRemove);
        assert_eq!(sp_ext.prop, Some(SpinelProp::MacSrcMatchExtEntries));
        assert_eq!(sp_ext.payload, &child_ieee.to_be_bytes());

        // Subsequent DataRequest must NOT deliver the expired ghost frame.
        let poll_after_expiry = build_short_data_req(child_short, 2);
        assert_eq!(
            host.handle_spinel_rx(
                &poll_after_expiry,
                t1 + MAC_TRANSACTION_PERSISTENCE_TIME_US + 1
            )
            .unwrap(),
            HostEvent::IndirectPoll {
                device_ieee: child_ieee,
                frame_sent: false,
            }
        );
        assert!(host
            .tick(t1 + MAC_TRANSACTION_PERSISTENCE_TIME_US + 1)
            .is_empty());

        // 3. Direct DataRequest expiry path (poll arrives past 7_680_000 us before tick()):
        //    must filter out the expired frame, return frame_sent = false, and emit PropValueRemove.
        let t2: u64 = 30_000_000;
        host.enqueue_indirect_tx_at(child_ieee, vec![0x41, 0x88, 0x33, 0xCA, 0xFE], t2);
        let poll_late = build_short_data_req(child_short, 3);
        assert_eq!(
            host.handle_spinel_rx(&poll_late, t2 + MAC_TRANSACTION_PERSISTENCE_TIME_US)
                .unwrap(),
            HostEvent::IndirectPoll {
                device_ieee: child_ieee,
                frame_sent: false,
            }
        );
        let late_cleanup = host.tick(t2 + MAC_TRANSACTION_PERSISTENCE_TIME_US);
        assert_eq!(late_cleanup.len(), 2);
        let late_short = decode_spinel_frame(&late_cleanup[0]).unwrap();
        assert_eq!(late_short.cmd, SpinelCmd::PropValueRemove);
        assert_eq!(late_short.prop, Some(SpinelProp::MacSrcMatchShortEntries));
        assert_eq!(late_short.payload, &child_short.to_le_bytes());
    }

    #[test]
    fn in_flight_slider_and_on_off_superseded_by_newer_command() {
        let mut shaper = StormShaper::new(StormShaperConfig::default());

        // 1. Brightness slider (CLUSTER_LEVEL_CONTROL): newer 90% command cancels un-ACKed 10%
        //    in-flight transaction so it cannot rubber-band at aps_ack_timeout_us (1,500 ms).
        let lvl_10 = build_zcl_move_to_level_with_on_off(1, 25, 0);
        let lvl_90 = build_zcl_move_to_level_with_on_off(2, 230, 0);
        shaper.enqueue_unicast(
            0x5001,
            1,
            1,
            CLUSTER_LEVEL_CONTROL,
            PROFILE_HA,
            lvl_10.clone(),
        );
        let tx_initial = shaper.tick(0);
        assert_eq!(tx_initial.len(), 1);
        assert_eq!(shaper.in_flight_count(), 1);

        // User drags slider to 90% at 500 ms while 10% is still un-ACKed in-flight.
        shaper.enqueue_unicast(
            0x5001,
            1,
            1,
            CLUSTER_LEVEL_CONTROL,
            PROFILE_HA,
            lvl_90.clone(),
        );
        assert_eq!(shaper.in_flight_count(), 0);

        let tx_90 = shaper.tick(500_000);
        assert_eq!(tx_90.len(), 1);
        match &tx_90[0] {
            ScheduledTx::Unicast(u) => assert_eq!(u.payload, lvl_90),
            other => panic!("expected 90% unicast, got {other:?}"),
        }
        assert_eq!(shaper.in_flight_count(), 1);

        // At 1,500 ms (when old 10% would have retried), NOTHING is emitted!
        assert!(shaper.tick(1_500_000).is_empty());
        assert_eq!(shaper.stats().aps_retries_sent, 0);

        // At 2,000 ms (500 ms + 1,500 ms), only the 90% command retries.
        let retry_90 = shaper.tick(2_000_000);
        assert_eq!(retry_90.len(), 1);
        match &retry_90[0] {
            ScheduledTx::Unicast(u) => assert_eq!(u.payload, lvl_90),
            other => panic!("expected 90% retry, got {other:?}"),
        }
        assert_eq!(shaper.stats().aps_retries_sent, 1);

        // 2. On/Off unicast superseded by newer enqueue_light_on_off(Off).
        let mut shaper2 = StormShaper::new(StormShaperConfig::default());
        assert!(shaper2.enqueue_light_on_off(0x5002, true, 0));
        let tx_on = shaper2.tick(100_000);
        assert_eq!(tx_on.len(), 1);
        assert_eq!(shaper2.in_flight_count(), 1);

        // Newer Off arrives at 200 ms -> immediately cancels in-flight On!
        assert!(shaper2.enqueue_light_on_off(0x5002, false, 200_000));
        assert_eq!(shaper2.in_flight_count(), 0);

        // Coalescer flushes Off at 300 ms.
        let tx_off = shaper2.tick(300_000);
        assert_eq!(tx_off.len(), 1);
        match &tx_off[0] {
            ScheduledTx::Unicast(u) => {
                let (_, cmd) = parse_zcl_on_off(&u.payload).unwrap();
                assert_eq!(cmd, OnOffCmd::Off);
            }
            other => panic!("expected Off unicast, got {other:?}"),
        }
        // At 1,600 ms (100 ms + 1,500 ms), old On must NOT retransmit!
        assert!(shaper2.tick(1_600_000).is_empty());

        // 3. GroupcastOnOff cancels stale in-flight and queued CLUSTER_ON_OFF unicasts for
        //    group members (even members not directly passed to enqueue_light_on_off because
        //    they were freshly known to be in the target state) without touching other clusters.
        let mut shaper3 = StormShaper::new(StormShaperConfig::default());
        shaper3.register_group(0x1010, [0x6001, 0x6002, 0x6003]);
        // Member 0x6001 has a stale in-flight OnOff unicast AND an unrelated LevelControl unicast.
        shaper3.enqueue_unicast(
            0x6001,
            1,
            1,
            CLUSTER_ON_OFF,
            PROFILE_HA,
            build_zcl_on_off(1, OnOffCmd::On),
        );
        shaper3.enqueue_unicast(
            0x6001,
            1,
            1,
            CLUSTER_LEVEL_CONTROL,
            PROFILE_HA,
            lvl_90.clone(),
        );
        assert_eq!(shaper3.tick(0).len(), 1); // 0x6001 OnOff now in-flight
        assert_eq!(shaper3.tick(20_000).len(), 1); // 0x6001 LevelControl now in-flight
        assert_eq!(shaper3.in_flight_count(), 2);

        // Mark 0x6001 as freshly known Off (so 0x6002 + 0x6003 coalesce safely into Group 0x1010 Off
        // without enqueue_light_on_off ever being called for 0x6001).
        shaper3.update_light_state_at(0x6001, false, 50_000);
        assert!(shaper3.enqueue_light_on_off(0x6002, false, 50_000));
        assert!(shaper3.enqueue_light_on_off(0x6003, false, 52_000));

        let gc = shaper3.tick(160_000);
        assert_eq!(
            gc,
            vec![ScheduledTx::GroupcastOnOff {
                group_id: 0x1010,
                on: false,
            }]
        );
        // 0x6001's stale CLUSTER_ON_OFF in-flight was cancelled by the Groupcast, while its
        // CLUSTER_LEVEL_CONTROL transaction remains intact!
        assert_eq!(shaper3.in_flight_count(), 1);
        // At 1,500 ms (when 0x6001's OnOff would have retried), nothing retries.
        assert!(shaper3.tick(1_500_000).is_empty());
        // At 1,520 ms (20 ms + 1,500 ms), only LevelControl retries.
        let lvl_retry = shaper3.tick(1_520_000);
        assert_eq!(lvl_retry.len(), 1);
        match &lvl_retry[0] {
            ScheduledTx::Unicast(u) => assert_eq!(u.cluster_id, CLUSTER_LEVEL_CONTROL),
            other => panic!("expected LevelControl retry, got {other:?}"),
        }
    }

    #[test]
    fn indirect_tx_delivery_of_last_frame_clears_fpb_and_uses_last_tick_us() {
        let cfg = ZigbeeHostConfig::new(0x1A62, COORD_IEEE, TEST_NWK_KEY, 15);
        let mut host = ZigbeeHost::new(cfg);

        // Advance uptime past 7.68 s to 10_000_000 us.
        let uptime: u64 = 10_000_000;
        assert!(host.tick(uptime).is_empty());

        let child_short: u16 = 0x4343;
        let child_ieee: u64 = DEVICE_IEEE + 7;

        // Register child short <-> IEEE mapping via ZDO Device_annce.
        let annce = DeviceAnnce {
            tsn: 1,
            nwk_addr: child_short,
            ieee_addr: child_ieee,
            capability: 0b0000_0000,
        };
        let mut zdo_aps =
            ApsHeader::zdo(ApsDeliveryMode::Broadcast, ZDO_DEVICE_ANNCE, 1, false).encode();
        zdo_aps.extend_from_slice(&annce.encode());
        let annce_rx = wrap_device_spinel_data(
            0x1A62,
            child_short,
            child_ieee,
            &TEST_NWK_KEY,
            1,
            NwkFrameType::Data,
            &zdo_aps,
        );
        assert_eq!(
            host.handle_spinel_rx(&annce_rx, uptime).unwrap(),
            HostEvent::DeviceAnnounced(annce)
        );

        // Enqueue via enqueue_indirect_tx (no explicit timestamp) -> must stamp last_tick_us (10_000_000).
        let psdu = vec![0x41, 0x88, 0x55, 0xCA, 0xFE];
        host.enqueue_indirect_tx(child_ieee, psdu.clone());

        // Must survive up to 10_000_000 + 7_680_000 - 1 us without premature expiry!
        let just_before_expiry = uptime + MAC_TRANSACTION_PERSISTENCE_TIME_US - 1;
        assert!(host.tick(just_before_expiry).is_empty());

        // Delivering the last indirect TX frame via MAC Data Request must emit StreamRaw +
        // PropValueRemove for both MacSrcMatchShortEntries and MacSrcMatchExtEntries to clear FPB.
        let poll_builder = FrameBuilder {
            fcf: FrameControl {
                frame_type: FrameType::MacCommand,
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
            seq_num: Some(1),
            dst_pan_id: Some(0x1A62),
            dst_addr: Addr::Short(COORDINATOR_SHORT_ADDR),
            src_pan_id: None,
            src_addr: Addr::Short(child_short),
            aux_security: None,
            header_ies: &[],
            payload: &[MAC_CMD_DATA_REQUEST],
        };
        let mut poll_psdu = [0u8; MAX_PSDU_LEN];
        let poll_len = build_frame(&poll_builder, &mut poll_psdu).unwrap();
        let poll_sp = SpinelFrame {
            header: SpinelHeader::new(Iid::Zigbee, 0),
            cmd: SpinelCmd::PropValueIs,
            prop: Some(SpinelProp::StreamRaw),
            payload: &poll_psdu[..poll_len],
        };
        let mut poll_raw = vec![0u8; poll_len + 16];
        let poll_sp_len = encode_spinel_frame(&poll_sp, &mut poll_raw).unwrap();
        poll_raw.truncate(poll_sp_len);

        assert_eq!(
            host.handle_spinel_rx(&poll_raw, just_before_expiry)
                .unwrap(),
            HostEvent::IndirectPoll {
                device_ieee: child_ieee,
                frame_sent: true,
            }
        );
        let delivered = host.tick(just_before_expiry);
        assert_eq!(delivered.len(), 3);
        let d0 = decode_spinel_frame(&delivered[0]).unwrap();
        assert_eq!(d0.cmd, SpinelCmd::PropValueSet);
        assert_eq!(d0.prop, Some(SpinelProp::StreamRaw));
        assert_eq!(d0.payload, psdu.as_slice());

        let d1 = decode_spinel_frame(&delivered[1]).unwrap();
        assert_eq!(d1.cmd, SpinelCmd::PropValueRemove);
        assert_eq!(d1.prop, Some(SpinelProp::MacSrcMatchShortEntries));
        assert_eq!(d1.payload, &child_short.to_le_bytes());

        let d2 = decode_spinel_frame(&delivered[2]).unwrap();
        assert_eq!(d2.cmd, SpinelCmd::PropValueRemove);
        assert_eq!(d2.prop, Some(SpinelProp::MacSrcMatchExtEntries));
        assert_eq!(d2.payload, &child_ieee.to_be_bytes());

        // Verify enqueue_indirect_tx expires exactly at last_tick_us + MAC_TRANSACTION_PERSISTENCE_TIME_US.
        let t2 = 20_000_000u64;
        assert!(host.tick(t2).is_empty());
        host.enqueue_indirect_tx(child_ieee, vec![0x41, 0x88, 0x66, 0xDE, 0xAD]);
        assert!(host
            .tick(t2 + MAC_TRANSACTION_PERSISTENCE_TIME_US - 1)
            .is_empty());
        let expired = host.tick(t2 + MAC_TRANSACTION_PERSISTENCE_TIME_US);
        assert_eq!(expired.len(), 2);
        assert_eq!(
            decode_spinel_frame(&expired[0]).unwrap().prop,
            Some(SpinelProp::MacSrcMatchShortEntries)
        );
        assert_eq!(
            decode_spinel_frame(&expired[1]).unwrap().prop,
            Some(SpinelProp::MacSrcMatchExtEntries)
        );

        // Verify purge_device_state (NWK Leave with rejoin=false) also clears FPB when indirect TX was queued.
        let t3 = 30_000_000u64;
        assert!(host.tick(t3).is_empty());
        host.enqueue_indirect_tx(child_ieee, vec![0x41, 0x88, 0x77, 0xBE, 0xEF]);
        let leave_wire = build_leave_cmd(&LeaveCmd {
            remove_children: false,
            request: false,
            rejoin: false,
        });
        let leave_rx = wrap_device_spinel_data(
            0x1A62,
            child_short,
            child_ieee,
            &TEST_NWK_KEY,
            2,
            NwkFrameType::Command,
            &leave_wire,
        );
        assert_eq!(
            host.handle_spinel_rx(&leave_rx, t3 + 1_000).unwrap(),
            HostEvent::DeviceLeft {
                short_addr: child_short,
                ieee: child_ieee,
            }
        );
        let leave_tx = host.tick(t3 + 1_000);
        assert_eq!(leave_tx.len(), 2);
        let l0 = decode_spinel_frame(&leave_tx[0]).unwrap();
        assert_eq!(l0.cmd, SpinelCmd::PropValueRemove);
        assert_eq!(l0.prop, Some(SpinelProp::MacSrcMatchShortEntries));
        assert_eq!(l0.payload, &child_short.to_le_bytes());
        let l1 = decode_spinel_frame(&leave_tx[1]).unwrap();
        assert_eq!(l1.cmd, SpinelCmd::PropValueRemove);
        assert_eq!(l1.prop, Some(SpinelProp::MacSrcMatchExtEntries));
        assert_eq!(l1.payload, &child_ieee.to_be_bytes());
    }

    #[test]
    fn fresh_state_match_dedup_still_cancels_contradicting_pending_verification() {
        let mut shaper = StormShaper::new(StormShaperConfig::default());
        shaper.set_verification_sweep(true, 150_000, 25_000);
        shaper.register_group(0x1020, [0x7001, 0x7002]);

        // Groupcast On schedules pending verifications (expected_on = true) for both members.
        assert!(shaper.enqueue_light_on_off(0x7001, true, 0));
        assert!(shaper.enqueue_light_on_off(0x7002, true, 1_000));
        let gc = shaper.tick(100_000);
        assert_eq!(
            gc,
            vec![ScheduledTx::GroupcastOnOff {
                group_id: 0x1020,
                on: true,
            }]
        );
        assert_eq!(shaper.pending_verifications(), 2);

        // 0x7001 is freshly known to be Off, and user commands Off -> dedup returns false,
        // yet MUST still cancel the contradicting expected_on = true verification!
        shaper.update_light_state_at(0x7001, false, 120_000);
        assert!(!shaper.enqueue_light_on_off(0x7001, false, 130_000));
        assert_eq!(shaper.stats().deduped_commands, 1);
        assert_eq!(shaper.pending_verifications(), 1);

        // Confirming 0x7001 as Off must NOT enqueue a corrective On retry.
        shaper.confirm_light_state(0x7001, false, 140_000);
        assert_eq!(shaper.stats().verification_retries_enqueued, 0);
        assert_eq!(shaper.queued_unicast_count(), 0);

        // At 250 ms (100 ms + 150 ms), 0x7001's probe would have been due, but only 0x7002
        // remains pending (due at 275 ms).
        assert!(shaper.tick(250_000).is_empty());
        let probe = shaper.tick(275_000);
        assert_eq!(probe.len(), 1);
        match &probe[0] {
            ScheduledTx::Unicast(u) => assert_eq!(u.dst_addr, 0x7002),
            other => panic!("expected verification probe for 0x7002, got {other:?}"),
        }
    }

    #[test]
    fn same_tick_coalescer_flush_supersedes_in_flight_retry_without_double_emit() {
        let mut shaper = StormShaper::new(StormShaperConfig::default());
        shaper.register_group(0x1021, [0x7101, 0x7102, 0x7103]);

        // Send an initial On unicast to 0x7101 at t = 0 -> retry timeout at t = 1_500_000.
        shaper.enqueue_unicast(
            0x7101,
            1,
            1,
            CLUSTER_ON_OFF,
            PROFILE_HA,
            build_zcl_on_off(1, OnOffCmd::On),
        );
        assert_eq!(shaper.tick(0).len(), 1);
        assert_eq!(shaper.in_flight_count(), 1);

        // Mark 0x7101 freshly Off so 0x7102 + 0x7103 coalesce into Group 0x1021 Off
        // with coalesce_window_start_us = 1_400_000 -> flush due at exact same tick 1_500_000!
        shaper.update_light_state_at(0x7101, false, 1_400_000);
        assert!(shaper.enqueue_light_on_off(0x7102, false, 1_400_000));
        assert!(shaper.enqueue_light_on_off(0x7103, false, 1_405_000));
        assert_eq!(shaper.in_flight_count(), 1);

        // At t = 1_500_000, flush_coalescer runs BEFORE retry timeout evaluation:
        // only the superseding Groupcast is emitted, 0x7101's stale retry is cancelled,
        // and aps_retries_sent stays 0.
        let txs = shaper.tick(1_500_000);
        assert_eq!(
            txs,
            vec![ScheduledTx::GroupcastOnOff {
                group_id: 0x1021,
                on: false,
            }]
        );
        assert_eq!(shaper.in_flight_count(), 0);
        assert_eq!(shaper.stats().aps_retries_sent, 0);
        assert_eq!(shaper.stats().coalesced_groupcasts, 1);
    }

    #[test]
    fn mixed_polarity_window_cached_on_member_commanded_off_not_dropped() {
        let mut shaper = StormShaper::new(StormShaperConfig::default());
        shaper.register_group(0x1030, [0x7201, 0x7202, 0x7203]);

        // 0x7201 is freshly cached ON, then commanded OFF in the same window as 0x7202 + 0x7203 ON.
        shaper.update_light_state_at(0x7201, true, 0);
        assert!(shaper.enqueue_light_on_off(0x7201, false, 1_000));
        assert!(shaper.enqueue_light_on_off(0x7202, true, 2_000));
        assert!(shaper.enqueue_light_on_off(0x7203, true, 3_000));

        // Flush at 101_000: must NOT coalesce 0x7202+0x7203 into groupcast ON (which would drop/cancel 0x7201 OFF).
        let mut emitted = Vec::new();
        for step in 0..4 {
            emitted.extend(shaper.tick(101_000 + step * 25_000));
        }
        assert_eq!(shaper.stats().coalesced_groupcasts, 0);
        let unicasts: Vec<(u16, u8)> = emitted
            .iter()
            .filter_map(|tx| match tx {
                ScheduledTx::Unicast(u) => Some((u.dst_addr, u.payload[2])),
                _ => None,
            })
            .collect();
        assert_eq!(unicasts.len(), 3);
        assert!(unicasts.contains(&(0x7201, OnOffCmd::Off as u8)));
        assert!(unicasts.contains(&(0x7202, OnOffCmd::On as u8)));
        assert!(unicasts.contains(&(0x7203, OnOffCmd::On as u8)));
    }

    #[test]
    fn mixed_polarity_window_cached_off_member_commanded_on_with_sweep_not_reversed() {
        let mut shaper = StormShaper::new(StormShaperConfig::default());
        shaper.set_verification_sweep(true, 150_000, 25_000);
        shaper.register_group(0x1031, [0x7301, 0x7302, 0x7303]);

        // 0x7301 is freshly cached OFF, then commanded ON in the same window as 0x7302 + 0x7303 OFF.
        shaper.update_light_state_at(0x7301, false, 0);
        assert!(shaper.enqueue_light_on_off(0x7301, true, 1_000));
        assert!(shaper.enqueue_light_on_off(0x7302, false, 2_000));
        assert!(shaper.enqueue_light_on_off(0x7303, false, 3_000));

        let mut emitted = Vec::new();
        for step in 0..4 {
            emitted.extend(shaper.tick(101_000 + step * 25_000));
        }
        assert_eq!(shaper.stats().coalesced_groupcasts, 0);
        assert_eq!(shaper.pending_verifications(), 0);
        let unicasts: Vec<(u16, u8)> = emitted
            .iter()
            .filter_map(|tx| match tx {
                ScheduledTx::Unicast(u) => Some((u.dst_addr, u.payload[2])),
                _ => None,
            })
            .collect();
        assert_eq!(unicasts.len(), 3);
        assert!(unicasts.contains(&(0x7301, OnOffCmd::On as u8)));
        assert!(unicasts.contains(&(0x7302, OnOffCmd::Off as u8)));
        assert!(unicasts.contains(&(0x7303, OnOffCmd::Off as u8)));

        // Confirming 0x7301 as ON later must never trigger a corrective OFF retry.
        shaper.confirm_light_state(0x7301, true, 300_000);
        assert_eq!(shaper.stats().verification_retries_enqueued, 0);
    }

    #[test]
    fn verification_probe_exhaustion_prunes_pending_verification_no_phantom_retry() {
        let mut shaper = StormShaper::new(StormShaperConfig::default());
        shaper.set_verification_sweep(true, 150_000, 25_000);
        shaper.register_group(0x1032, [0x7401, 0x7402]);

        assert!(shaper.enqueue_light_on_off(0x7401, true, 0));
        assert!(shaper.enqueue_light_on_off(0x7402, true, 1_000));
        assert_eq!(shaper.tick(100_000).len(), 1);
        assert_eq!(shaper.pending_verifications(), 2);

        // Confirm 0x7402 immediately so only 0x7401 remains to be probed.
        shaper.confirm_light_state(0x7402, true, 120_000);
        assert_eq!(shaper.pending_verifications(), 1);

        // At t = 250_000, verification probe for 0x7401 is sent.
        let p0 = shaper.tick(250_000);
        assert_eq!(p0.len(), 1);
        assert_eq!(shaper.stats().verification_probes_sent, 1);
        assert_eq!(shaper.in_flight_count(), 1);

        // Exhaust all 3 APS retries without ACKing:
        // Retry 1 @ 1_750_000, Retry 2 @ 3_250_000, Retry 3 @ 4_750_000, Exhaust @ 6_250_000.
        assert_eq!(shaper.tick(1_750_000).len(), 1);
        assert_eq!(shaper.tick(3_250_000).len(), 1);
        assert_eq!(shaper.tick(4_750_000).len(), 1);
        assert_eq!(shaper.pending_verifications(), 1);
        assert!(shaper.tick(6_250_000).is_empty());

        assert_eq!(shaper.in_flight_count(), 0);
        assert_eq!(shaper.stats().aps_tx_failures, 1);
        assert_eq!(shaper.pending_verifications(), 0);

        // A subsequent state report for 0x7401 must NOT enqueue a phantom corrective retry.
        shaper.confirm_light_state(0x7401, false, 7_000_000);
        assert_eq!(shaper.stats().verification_retries_enqueued, 0);
        assert_eq!(shaper.queued_unicast_count(), 0);
    }

    #[test]
    fn same_polarity_enqueue_cancels_in_flight_verification_probe_without_stranding() {
        let mut shaper = StormShaper::new(StormShaperConfig::default());
        shaper.set_verification_sweep(true, 150_000, 25_000);
        shaper.register_group(0x1033, [0x7501, 0x7502]);

        assert!(shaper.enqueue_light_on_off(0x7501, true, 0));
        assert!(shaper.enqueue_light_on_off(0x7502, true, 1_000));
        assert_eq!(shaper.tick(100_000).len(), 1);
        assert_eq!(shaper.pending_verifications(), 2);

        // Probe for 0x7501 is emitted at t = 250_000 (probe_sent = true, in-flight).
        assert_eq!(shaper.tick(250_000).len(), 1);
        assert_eq!(shaper.in_flight_count(), 1);

        // Re-commanding 0x7501 ON (same polarity, state unknown -> not deduped) cancels
        // its in-flight CLUSTER_ON_OFF probe AND must remove its pending_verification entry.
        assert!(shaper.enqueue_light_on_off(0x7501, true, 260_000));
        assert_eq!(shaper.in_flight_count(), 0);
        assert_eq!(shaper.pending_verifications(), 1);

        // Confirming 0x7502 leaves 0 pending verifications (0x7501 was not stranded).
        shaper.confirm_light_state(0x7502, true, 265_000);
        assert_eq!(shaper.pending_verifications(), 0);
    }

    #[test]
    fn unencrypted_update_device_left_and_spoofed_nwk_leave_cannot_purge_victim() {
        let cfg = ZigbeeHostConfig::new(0x1A62, COORD_IEEE, TEST_NWK_KEY, 15);
        let mut host = ZigbeeHost::new(cfg);

        let victim_short = 0x3333u16;
        let victim_ieee = 0x0015_8D00_AAAA_3333u64;
        let attacker_short = 0x4444u16;
        let attacker_ieee = 0x0015_8D00_DEAD_4444u64;
        let victim_tclk = [0x5Au8; 16];

        // Provision & verify victim's unique TCLK and seed NWK/APS anti-replay counters.
        host.register_pending_tclk(victim_ieee, victim_tclk);
        let verify_cmd = VerifyKeyCommand::for_tclk(victim_ieee, &victim_tclk);
        let (ok, _) = host
            .handle_tclk_verify_key(victim_short, &verify_cmd)
            .unwrap();
        assert!(ok);
        assert_eq!(host.device_link_key(victim_ieee), victim_tclk);
        host.restore_incoming_frame_counters(&[(victim_ieee, 50)]);
        host.restore_incoming_aps_frame_counters(&[(victim_ieee, 20)]);

        // Seed victim short_to_ieee via a legitimate Device_annce.
        let annce = DeviceAnnce {
            tsn: 1,
            nwk_addr: victim_short,
            ieee_addr: victim_ieee,
            capability: 0b0000_1110,
        };
        let mut annce_aps =
            ApsHeader::zdo(ApsDeliveryMode::Broadcast, ZDO_DEVICE_ANNCE, 1, false).encode();
        annce_aps.extend_from_slice(&annce.encode());
        let annce_rx = wrap_device_spinel_data(
            0x1A62,
            victim_short,
            victim_ieee,
            &TEST_NWK_KEY,
            51,
            NwkFrameType::Data,
            &annce_aps,
        );
        host.handle_spinel_rx(&annce_rx, 1_000).unwrap();

        // 1. Unencrypted Update-Device(DeviceLeft) from an unprovisioned attacker IEEE MUST be rejected!
        let fake_left = UpdateDeviceCommand {
            device_ieee: victim_ieee,
            device_short: victim_short,
            status: UpdateDeviceStatus::DeviceLeft,
        };
        let mut plain_left_aps = ApsHeader::command(1, false, false).encode();
        plain_left_aps.extend_from_slice(&fake_left.encode());
        let plain_left_rx = wrap_device_spinel_data(
            0x1A62,
            attacker_short,
            attacker_ieee,
            &TEST_NWK_KEY,
            1,
            NwkFrameType::Data,
            &plain_left_aps,
        );
        assert_eq!(
            host.handle_spinel_rx(&plain_left_rx, 2_000),
            Err(HostError::ApsZcl(ApsZclError::SecurityNotEnabled))
        );
        assert_eq!(host.device_link_key(victim_ieee), victim_tclk);
        assert!(host
            .export_incoming_frame_counters()
            .contains(&(victim_ieee, 51)));
        assert!(host
            .export_incoming_aps_frame_counters()
            .contains(&(victim_ieee, 20)));

        // 2. Spoofed NWK_CMD_LEAVE where nwk_header.src_ieee (victim) != aux.source_ieee (attacker)
        //    MUST NOT purge victim state!
        let leave_wire = build_leave_cmd(&LeaveCmd {
            remove_children: false,
            request: false,
            rejoin: false,
        });
        let mut nwk_fcf = NwkFrameControl::command_secured();
        nwk_fcf.src_ieee = true;
        let spoof_nwk_hdr = NwkHeader {
            frame_ctrl: nwk_fcf,
            dst_addr: COORDINATOR_SHORT_ADDR,
            src_addr: victim_short,
            radius: 5,
            seq_num: 1,
            dst_ieee: None,
            src_ieee: Some(victim_ieee),
            multicast_ctrl: None,
            source_route: None,
        };
        let spoof_aux = NwkAuxSecHeader::network_key(2, attacker_ieee, 0);
        let spoof_nwk_bytes =
            encrypt_nwk_frame(&spoof_nwk_hdr, &spoof_aux, &leave_wire, &TEST_NWK_KEY).unwrap();
        let mac_builder = FrameBuilder {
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
            seq_num: Some(1),
            dst_pan_id: Some(0x1A62),
            dst_addr: Addr::Short(COORDINATOR_SHORT_ADDR),
            src_pan_id: None,
            src_addr: Addr::Short(attacker_short),
            aux_security: None,
            header_ies: &[],
            payload: &spoof_nwk_bytes,
        };
        let mut psdu = [0u8; MAX_PSDU_LEN];
        let psdu_len = build_frame(&mac_builder, &mut psdu).unwrap();
        let sp = SpinelFrame {
            header: SpinelHeader::new(Iid::Zigbee, 0),
            cmd: SpinelCmd::PropValueIs,
            prop: Some(SpinelProp::StreamRaw),
            payload: &psdu[..psdu_len],
        };
        let mut spoof_rx = vec![0u8; psdu_len + 16];
        let sp_len = encode_spinel_frame(&sp, &mut spoof_rx).unwrap();
        spoof_rx.truncate(sp_len);

        assert_eq!(
            host.handle_spinel_rx(&spoof_rx, 3_000).unwrap(),
            HostEvent::NwkCommand {
                src_addr: victim_short,
                cmd_id: NWK_CMD_LEAVE,
            }
        );
        assert_eq!(host.device_link_key(victim_ieee), victim_tclk);
        assert!(host
            .export_incoming_frame_counters()
            .contains(&(victim_ieee, 51)));
        assert!(host
            .export_incoming_aps_frame_counters()
            .contains(&(victim_ieee, 20)));

        // 3. NWK_CMD_LEAVE with request = true MUST be ignored and MUST NOT purge victim state!
        let leave_req_wire = build_leave_cmd(&LeaveCmd {
            remove_children: false,
            request: true,
            rejoin: false,
        });
        let leave_req_rx = wrap_device_spinel_data(
            0x1A62,
            victim_short,
            victim_ieee,
            &TEST_NWK_KEY,
            52,
            NwkFrameType::Command,
            &leave_req_wire,
        );
        assert_eq!(
            host.handle_spinel_rx(&leave_req_rx, 4_000).unwrap(),
            HostEvent::NwkCommand {
                src_addr: victim_short,
                cmd_id: NWK_CMD_LEAVE,
            }
        );
        assert_eq!(host.device_link_key(victim_ieee), victim_tclk);
        assert!(host
            .export_incoming_frame_counters()
            .contains(&(victim_ieee, 52)));
        assert!(host
            .export_incoming_aps_frame_counters()
            .contains(&(victim_ieee, 20)));
    }

    #[test]
    fn rfd_association_respects_max_end_device_children_and_reassoc_evicts_old_short() {
        let mut cfg = ZigbeeHostConfig::new(0x1A62, COORD_IEEE, TEST_NWK_KEY, 15);
        cfg.max_end_device_children = 2;
        let mut host = ZigbeeHost::new(cfg);
        host.permit_join(60, 1_000);

        let build_assoc_req = |device_ieee: u64, capability: u8| -> Vec<u8> {
            let payload = [MAC_CMD_ASSOCIATION_REQUEST, capability];
            let builder = FrameBuilder {
                fcf: FrameControl {
                    frame_type: FrameType::MacCommand,
                    security_enabled: false,
                    frame_pending: false,
                    ack_request: true,
                    pan_id_compression: false,
                    seq_num_suppression: false,
                    ie_present: false,
                    dst_addr_mode: AddrMode::Short,
                    frame_version: FrameVersion::Ieee2003,
                    src_addr_mode: AddrMode::Extended,
                },
                seq_num: Some(1),
                dst_pan_id: Some(0x1A62),
                dst_addr: Addr::Short(COORDINATOR_SHORT_ADDR),
                src_pan_id: Some(0xFFFF),
                src_addr: Addr::Extended(device_ieee),
                aux_security: None,
                header_ies: &[],
                payload: &payload,
            };
            let mut psdu = [0u8; MAX_PSDU_LEN];
            let len = build_frame(&builder, &mut psdu).unwrap();
            let sp = SpinelFrame {
                header: SpinelHeader::new(Iid::Zigbee, 0),
                cmd: SpinelCmd::PropValueIs,
                prop: Some(SpinelProp::StreamRaw),
                payload: &psdu[..len],
            };
            let mut raw = vec![0u8; len + 16];
            let sp_len = encode_spinel_frame(&sp, &mut raw).unwrap();
            raw.truncate(sp_len);
            raw
        };

        let rfd1 = 0x0015_8D00_3333_0001u64;
        let rfd2 = 0x0015_8D00_3333_0002u64;
        let rfd3 = 0x0015_8D00_3333_0003u64;

        // 1. Accept up to max_end_device_children = 2 RFDs.
        assert_eq!(
            host.handle_spinel_rx(&build_assoc_req(rfd1, 0b1000_0000), 2_000)
                .unwrap(),
            HostEvent::AssociationResponded {
                device_ieee: rfd1,
                assigned_short: 0x1000,
                status: MAC_ASSOC_STATUS_SUCCESS,
            }
        );
        assert_eq!(
            host.handle_spinel_rx(&build_assoc_req(rfd2, 0b1000_0000), 2_100)
                .unwrap(),
            HostEvent::AssociationResponded {
                device_ieee: rfd2,
                assigned_short: 0x1001,
                status: MAC_ASSOC_STATUS_SUCCESS,
            }
        );
        // 3rd RFD exceeds capacity -> PAN_AT_CAPACITY.
        assert_eq!(
            host.handle_spinel_rx(&build_assoc_req(rfd3, 0b1000_0000), 2_200)
                .unwrap(),
            HostEvent::AssociationResponded {
                device_ieee: rfd3,
                assigned_short: 0xFFFF,
                status: MAC_ASSOC_STATUS_PAN_AT_CAPACITY,
            }
        );

        // 2. Re-associating rfd1 reuses its existing valid short address 0x1000 without burning a new slot.
        assert_eq!(
            host.handle_spinel_rx(&build_assoc_req(rfd1, 0b1000_0000), 2_300)
                .unwrap(),
            HostEvent::AssociationResponded {
                device_ieee: rfd1,
                assigned_short: 0x1000,
                status: MAC_ASSOC_STATUS_SUCCESS,
            }
        );
        assert_eq!(host.short_to_ieee(0x1000), Some(rfd1));

        // 3. rfd1 leaves via NWK_CMD_LEAVE -> decrements end-device child count, freeing capacity for rfd3.
        let leave_wire = build_leave_cmd(&LeaveCmd {
            remove_children: false,
            request: false,
            rejoin: false,
        });
        let leave_rx = wrap_device_spinel_data(
            0x1A62,
            0x1000,
            rfd1,
            &TEST_NWK_KEY,
            1,
            NwkFrameType::Command,
            &leave_wire,
        );
        assert_eq!(
            host.handle_spinel_rx(&leave_rx, 2_400).unwrap(),
            HostEvent::DeviceLeft {
                short_addr: 0x1000,
                ieee: rfd1,
            }
        );
        assert_eq!(
            host.handle_spinel_rx(&build_assoc_req(rfd3, 0b1000_0000), 2_500)
                .unwrap(),
            HostEvent::AssociationResponded {
                device_ieee: rfd3,
                assigned_short: 0x1002,
                status: MAC_ASSOC_STATUS_SUCCESS,
            }
        );
        assert_eq!(host.short_to_ieee(0x1002), Some(rfd3));
    }

    #[test]
    fn end_device_children_tracks_direct_associations_distinct_from_remote_annce_and_ffd_reassoc() {
        let build_assoc_req = |device_ieee: u64, capability: u8| -> Vec<u8> {
            let payload = [MAC_CMD_ASSOCIATION_REQUEST, capability];
            let builder = FrameBuilder {
                fcf: FrameControl {
                    frame_type: FrameType::MacCommand,
                    security_enabled: false,
                    frame_pending: false,
                    ack_request: true,
                    pan_id_compression: false,
                    seq_num_suppression: false,
                    ie_present: false,
                    dst_addr_mode: AddrMode::Short,
                    frame_version: FrameVersion::Ieee2003,
                    src_addr_mode: AddrMode::Extended,
                },
                seq_num: Some(1),
                dst_pan_id: Some(0x1A62),
                dst_addr: Addr::Short(COORDINATOR_SHORT_ADDR),
                src_pan_id: Some(0xFFFF),
                src_addr: Addr::Extended(device_ieee),
                aux_security: None,
                header_ies: &[],
                payload: &payload,
            };
            let mut psdu = [0u8; MAX_PSDU_LEN];
            let len = build_frame(&builder, &mut psdu).unwrap();
            let sp = SpinelFrame {
                header: SpinelHeader::new(Iid::Zigbee, 0),
                cmd: SpinelCmd::PropValueIs,
                prop: Some(SpinelProp::StreamRaw),
                payload: &psdu[..len],
            };
            let mut raw = vec![0u8; len + 16];
            let sp_len = encode_spinel_frame(&sp, &mut raw).unwrap();
            raw.truncate(sp_len);
            raw
        };

        let build_rfd_annce = |short_addr: u16, ieee_addr: u64, fc: u32| -> Vec<u8> {
            let annce = DeviceAnnce {
                tsn: 1,
                nwk_addr: short_addr,
                ieee_addr,
                capability: 0b1000_0000, // RFD (bit 1 = 0)
            };
            let mut aps =
                ApsHeader::zdo(ApsDeliveryMode::Broadcast, ZDO_DEVICE_ANNCE, 1, false).encode();
            aps.extend_from_slice(&annce.encode());
            wrap_device_spinel_data(
                0x1A62,
                short_addr,
                ieee_addr,
                &TEST_NWK_KEY,
                fc,
                NwkFrameType::Data,
                &aps,
            )
        };

        // Case 1: max_end_device_children == 0: remote RFD sends ZDO_DEVICE_ANNCE, then attempts
        // direct MAC_CMD_ASSOCIATION_REQUEST -> MUST be rejected with PAN_AT_CAPACITY.
        {
            let mut cfg = ZigbeeHostConfig::new(0x1A62, COORD_IEEE, TEST_NWK_KEY, 15);
            cfg.max_end_device_children = 0;
            let mut host = ZigbeeHost::new(cfg);
            host.permit_join(60, 1_000);

            let remote_rfd_short = 0x4401u16;
            let remote_rfd_ieee = 0x0015_8D00_4444_0001u64;
            host.handle_spinel_rx(
                &build_rfd_annce(remote_rfd_short, remote_rfd_ieee, 1),
                1_100,
            )
            .unwrap();

            assert_eq!(
                host.handle_spinel_rx(&build_assoc_req(remote_rfd_ieee, 0b1000_0000), 1_200)
                    .unwrap(),
                HostEvent::AssociationResponded {
                    device_ieee: remote_rfd_ieee,
                    assigned_short: 0xFFFF,
                    status: MAC_ASSOC_STATUS_PAN_AT_CAPACITY,
                }
            );
        }

        // Cases 2 & 3: max_end_device_children == 2 with 2 direct RFD children.
        {
            let mut cfg = ZigbeeHostConfig::new(0x1A62, COORD_IEEE, TEST_NWK_KEY, 15);
            cfg.max_end_device_children = 2;
            let mut host = ZigbeeHost::new(cfg);
            host.permit_join(60, 1_000);

            let rfd1 = 0x0015_8D00_5555_0001u64;
            let rfd2 = 0x0015_8D00_5555_0002u64;
            let rfd3 = 0x0015_8D00_5555_0003u64;
            let remote_rfd_short = 0x4402u16;
            let remote_rfd_ieee = 0x0015_8D00_5555_0099u64;

            assert_eq!(
                host.handle_spinel_rx(&build_assoc_req(rfd1, 0b1000_0000), 2_000)
                    .unwrap(),
                HostEvent::AssociationResponded {
                    device_ieee: rfd1,
                    assigned_short: 0x1000,
                    status: MAC_ASSOC_STATUS_SUCCESS,
                }
            );
            assert_eq!(
                host.handle_spinel_rx(&build_assoc_req(rfd2, 0b1000_0000), 2_100)
                    .unwrap(),
                HostEvent::AssociationResponded {
                    device_ieee: rfd2,
                    assigned_short: 0x1001,
                    status: MAC_ASSOC_STATUS_SUCCESS,
                }
            );

            // Case 2: Remote RFD sends ZDO_DEVICE_ANNCE then leaves (purge_device_state) ->
            // direct child count must remain 2, so 3rd direct RFD is still rejected.
            host.handle_spinel_rx(
                &build_rfd_annce(remote_rfd_short, remote_rfd_ieee, 1),
                2_200,
            )
            .unwrap();
            let leave_wire = build_leave_cmd(&LeaveCmd {
                remove_children: false,
                request: false,
                rejoin: false,
            });
            let leave_rx = wrap_device_spinel_data(
                0x1A62,
                remote_rfd_short,
                remote_rfd_ieee,
                &TEST_NWK_KEY,
                2,
                NwkFrameType::Command,
                &leave_wire,
            );
            assert_eq!(
                host.handle_spinel_rx(&leave_rx, 2_300).unwrap(),
                HostEvent::DeviceLeft {
                    short_addr: remote_rfd_short,
                    ieee: remote_rfd_ieee,
                }
            );
            assert_eq!(
                host.handle_spinel_rx(&build_assoc_req(rfd3, 0b1000_0000), 2_400)
                    .unwrap(),
                HostEvent::AssociationResponded {
                    device_ieee: rfd3,
                    assigned_short: 0xFFFF,
                    status: MAC_ASSOC_STATUS_PAN_AT_CAPACITY,
                }
            );

            // Case 3: Direct RFD child (rfd1) re-associates as FFD (bit 1 = 1) ->
            // reuses its existing short address 0x1000 and decrements end-device child count
            // so rfd3 can now associate.
            assert_eq!(
                host.handle_spinel_rx(&build_assoc_req(rfd1, 0b1000_0010), 2_500)
                    .unwrap(),
                HostEvent::AssociationResponded {
                    device_ieee: rfd1,
                    assigned_short: 0x1000,
                    status: MAC_ASSOC_STATUS_SUCCESS,
                }
            );
            assert_eq!(
                host.handle_spinel_rx(&build_assoc_req(rfd3, 0b1000_0000), 2_600)
                    .unwrap(),
                HostEvent::AssociationResponded {
                    device_ieee: rfd3,
                    assigned_short: 0x1002,
                    status: MAC_ASSOC_STATUS_SUCCESS,
                }
            );
        }
    }

    #[test]
    fn loop9_decrypt_aps_command_payload_key_types_and_reject_network_key() {
        use crate::aps_zcl::{decrypt_aps_command_payload, derive_key_transport_key};
        use ieee802154_core::aes_ccm::{ccm_star_encrypt, SecurityLevel};

        let tc_link_key: [u8; 16] = [
            0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xAA, 0xBB, 0xCC, 0xDD, 0xEE,
            0xFF, 0x00,
        ];
        // Build HMAC-AES-MMO(tc_link_key, 0x02) (Key-Load Key) using aes_mmo_hash directly.
        let mut inner = [0u8; 17];
        let mut outer = [0u8; 32];
        for i in 0..16 {
            inner[i] = tc_link_key[i] ^ 0x36;
            outer[i] = tc_link_key[i] ^ 0x5C;
        }
        inner[16] = 0x02;
        outer[16..32].copy_from_slice(&aes_mmo_hash(&inner));
        let key_load_key = aes_mmo_hash(&outer);

        let build_aps_cmd_with_key_type = |key_type: ZigbeeKeyType,
                                           enc_key: &[u8; 16],
                                           fc: u32,
                                           payload: &[u8]|
         -> (Vec<u8>, usize) {
            let mut aps_hdr_buf = [0u8; 4];
            let aps_hdr_len = ApsHeader::command(7, true, false)
                .try_encode_into(&mut aps_hdr_buf)
                .unwrap();
            let aux = NwkAuxSecHeader {
                key_type,
                extended_nonce: true,
                sec_ctrl_upper: 0,
                frame_counter: fc,
                source_ieee: Some(DEVICE_IEEE),
                key_seq_num: if key_type == ZigbeeKeyType::NetworkKey {
                    Some(0)
                } else {
                    None
                },
            };
            let mut aux_crypto = [0u8; 14];
            let aux_len = aux
                .try_encode_into(aux.sec_ctrl_crypto(), &mut aux_crypto)
                .unwrap();
            let mut aad = Vec::with_capacity(aps_hdr_len + aux_len);
            aad.extend_from_slice(&aps_hdr_buf[..aps_hdr_len]);
            aad.extend_from_slice(&aux_crypto[..aux_len]);

            let nonce = build_zigbee_nonce(DEVICE_IEEE, fc, aux.sec_ctrl_crypto());
            let mut ct = payload.to_vec();
            let mut mic = [0u8; 4];
            ccm_star_encrypt(
                enc_key,
                &nonce,
                &aad,
                &mut ct,
                SecurityLevel::EncMic32,
                &mut mic,
            )
            .unwrap();

            let mut frame = Vec::new();
            frame.extend_from_slice(&aps_hdr_buf[..aps_hdr_len]);
            frame.push(aux.sec_ctrl_wire());
            frame.extend_from_slice(&aux_crypto[1..aux_len]);
            frame.extend_from_slice(&ct);
            frame.extend_from_slice(&mic);
            (frame, aps_hdr_len)
        };

        let sample = [0x08u8, 0x04];

        // 1. DataKey uses tc_link_key directly.
        let (f_data, hdr_len) =
            build_aps_cmd_with_key_type(ZigbeeKeyType::DataKey, &tc_link_key, 10, &sample);
        assert_eq!(
            decrypt_aps_command_payload(&f_data, hdr_len, &tc_link_key, Some(DEVICE_IEEE)).unwrap(),
            (10, sample.to_vec())
        );

        // 2. KeyTransportKey uses HMAC-AES-MMO(tc_link_key, 0x00).
        let ktk = derive_key_transport_key(&tc_link_key);
        let (f_ktk, hdr_len) =
            build_aps_cmd_with_key_type(ZigbeeKeyType::KeyTransportKey, &ktk, 11, &sample);
        assert_eq!(
            decrypt_aps_command_payload(&f_ktk, hdr_len, &tc_link_key, Some(DEVICE_IEEE)).unwrap(),
            (11, sample.to_vec())
        );

        // 3. KeyLoadKey uses HMAC-AES-MMO(tc_link_key, 0x02).
        let (f_klk, hdr_len) =
            build_aps_cmd_with_key_type(ZigbeeKeyType::KeyLoadKey, &key_load_key, 12, &sample);
        assert_eq!(
            decrypt_aps_command_payload(&f_klk, hdr_len, &tc_link_key, Some(DEVICE_IEEE)).unwrap(),
            (12, sample.to_vec())
        );

        // 4. NetworkKey is rejected with InvalidKeyType(NetworkKey).
        let (f_nwk, hdr_len) =
            build_aps_cmd_with_key_type(ZigbeeKeyType::NetworkKey, &tc_link_key, 13, &sample);
        assert_eq!(
            decrypt_aps_command_payload(&f_nwk, hdr_len, &tc_link_key, Some(DEVICE_IEEE)),
            Err(ApsZclError::Nwk(NwkError::InvalidKeyType(
                ZigbeeKeyType::NetworkKey as u8
            )))
        );
    }

    #[test]
    fn loop9_configure_reporting_rejects_nonzero_dir_and_unknown_data_type() {
        // Direction != 0x00 (e.g. 0x01 received attribute report) -> InvalidFrameControl.
        let mut dir_bad = vec![0x10, 0x01, ZCL_CMD_CONFIGURE_REPORTING];
        dir_bad.extend_from_slice(&[0x01, 0x00, 0x00, 0x0A, 0x00]);
        assert_eq!(
            parse_zcl_configure_reporting(&dir_bad),
            Err(ApsZclError::InvalidFrameControl)
        );

        // Unknown data type (0x38 = semi-float, not in supported table) -> UnsupportedDataType(0x38).
        let mut unknown_dt = vec![0x10, 0x02, ZCL_CMD_CONFIGURE_REPORTING];
        unknown_dt.extend_from_slice(&[
            0x00, // dir = 0
            0x00, 0x00, // attr_id
            0x38, // unknown data_type
            0x01, 0x00, // min_interval
            0x10, 0x00, // max_interval
        ]);
        assert_eq!(
            parse_zcl_configure_reporting(&unknown_dt),
            Err(ApsZclError::UnsupportedDataType(0x38))
        );

        // Known discrete (Bool, CharString) + analog (Uint16) still parse cleanly.
        let valid = build_zcl_configure_reporting(
            3,
            &[
                ReportingConfig {
                    attr_id: 0x0000,
                    data_type: ZCL_TYPE_BOOL,
                    min_interval: 1,
                    max_interval: 60,
                    reportable_change: Vec::new(),
                },
                ReportingConfig {
                    attr_id: 0x0005,
                    data_type: crate::aps_zcl::ZCL_TYPE_CHAR_STRING,
                    min_interval: 1,
                    max_interval: 60,
                    reportable_change: Vec::new(),
                },
                ReportingConfig {
                    attr_id: 0x0001,
                    data_type: ZCL_TYPE_UINT16,
                    min_interval: 5,
                    max_interval: 300,
                    reportable_change: vec![0x0A, 0x00],
                },
            ],
        );
        let (_, cfgs) = parse_zcl_configure_reporting(&valid).unwrap();
        assert_eq!(cfgs.len(), 3);
    }

    #[test]
    fn loop9_beacon_parser_rejects_thread_protocol_id() {
        let zigbee = ZigbeeBeaconPayload::for_coordinator(0x0102_0304_0506_0708, 0, 0, 0);
        let mut bytes = encode_zigbee_beacon_payload(&zigbee);
        assert!(parse_zigbee_beacon_payload(&bytes).is_ok());

        // Thread beacon uses Protocol ID = 0x03 on a shared MultiPAN channel.
        bytes[0] = 0x03;
        assert_eq!(
            parse_zigbee_beacon_payload(&bytes),
            Err(NwkError::UnsupportedProtocolVersion(0x03))
        );
    }

    #[test]
    fn loop9_update_device_via_router_clears_direct_child_and_indirect_tx() {
        let mut cfg = ZigbeeHostConfig::new(0x1A62, COORD_IEEE, TEST_NWK_KEY, 15);
        cfg.max_end_device_children = 1;
        let mut host = ZigbeeHost::new(cfg);
        host.permit_join(60, 1_000);

        let rfd1 = 0x0015_8D00_9900_0001u64;
        let rfd2 = 0x0015_8D00_9900_0002u64;
        let router_short = 0x2222u16;

        let build_assoc_req = |src_ieee: u64| -> Vec<u8> {
            let payload = [MAC_CMD_ASSOCIATION_REQUEST, 0b1000_0000]; // RFD
            let builder = FrameBuilder {
                fcf: FrameControl {
                    frame_type: FrameType::MacCommand,
                    security_enabled: false,
                    frame_pending: false,
                    ack_request: true,
                    pan_id_compression: false,
                    seq_num_suppression: false,
                    ie_present: false,
                    dst_addr_mode: AddrMode::Short,
                    frame_version: FrameVersion::Ieee2003,
                    src_addr_mode: AddrMode::Extended,
                },
                seq_num: Some(1),
                dst_pan_id: Some(0x1A62),
                dst_addr: Addr::Short(COORDINATOR_SHORT_ADDR),
                src_pan_id: Some(0xFFFF),
                src_addr: Addr::Extended(src_ieee),
                aux_security: None,
                header_ies: &[],
                payload: &payload,
            };
            let mut psdu = [0u8; MAX_PSDU_LEN];
            let psdu_len = build_frame(&builder, &mut psdu).unwrap();
            let sp = SpinelFrame {
                header: SpinelHeader::new(Iid::Zigbee, 0),
                cmd: SpinelCmd::PropValueIs,
                prop: Some(SpinelProp::StreamRaw),
                payload: &psdu[..psdu_len],
            };
            let mut raw = vec![0u8; psdu_len + 16];
            let sp_len = encode_spinel_frame(&sp, &mut raw).unwrap();
            raw.truncate(sp_len);
            raw
        };

        // Direct RFD1 associates -> occupies the single direct child slot and queues indirect AssocRsp.
        let ev = host
            .handle_spinel_rx(&build_assoc_req(rfd1), 2_000)
            .unwrap();
        let old_short = match ev {
            HostEvent::AssociationResponded {
                assigned_short,
                status: MAC_ASSOC_STATUS_SUCCESS,
                ..
            } => assigned_short,
            other => panic!("expected success assoc, got {other:?}"),
        };
        // Queue an indirect TX frame for direct child rfd1 and drain initial frames.
        host.enqueue_indirect_tx_at(rfd1, vec![0xAA, 0xBB], 2_050);
        let _ = host.tick(2_100);

        // RFD2 is rejected while RFD1 occupies the direct child slot.
        assert_eq!(
            host.handle_spinel_rx(&build_assoc_req(rfd2), 2_200)
                .unwrap(),
            HostEvent::AssociationResponded {
                device_ieee: rfd2,
                assigned_short: 0xFFFF,
                status: MAC_ASSOC_STATUS_PAN_AT_CAPACITY,
            }
        );

        // Router reports RFD1 rejoined under router_short with a new short address 0x4567.
        let upd = UpdateDeviceCommand {
            device_ieee: rfd1,
            device_short: 0x4567,
            status: UpdateDeviceStatus::StandardUnsecuredJoin,
        };
        host.handle_update_device(router_short, upd, 2_300).unwrap();

        // Direct child slot was freed, indirect_tx_queue was cleared, and src-match remove frames
        // for old_short & rfd1 were emitted before bind_short_to_ieee overwrote short_to_ieee.
        assert_eq!(host.short_to_ieee(0x4567), Some(rfd1));
        let tx_frames = host.tick(2_400);
        let mut saw_ext_remove = false;
        let mut saw_short_remove = false;
        for f in &tx_frames {
            let sp = decode_spinel_frame(f).unwrap();
            if sp.cmd == SpinelCmd::PropValueRemove {
                if sp.prop == Some(SpinelProp::MacSrcMatchExtEntries)
                    && sp.payload == rfd1.to_be_bytes()
                {
                    saw_ext_remove = true;
                }
                if sp.prop == Some(SpinelProp::MacSrcMatchShortEntries)
                    && sp.payload == old_short.to_le_bytes()
                {
                    saw_short_remove = true;
                }
            }
        }
        assert!(saw_ext_remove, "expected MacSrcMatchExtEntries remove");
        assert!(
            saw_short_remove,
            "expected MacSrcMatchShortEntries remove for old_short"
        );

        // Now RFD2 can associate directly!
        assert_eq!(
            host.handle_spinel_rx(&build_assoc_req(rfd2), 2_500)
                .unwrap(),
            HostEvent::AssociationResponded {
                device_ieee: rfd2,
                assigned_short: 0x1001,
                status: MAC_ASSOC_STATUS_SUCCESS,
            }
        );
    }

    #[test]
    fn loop9_tclk_verify_key_with_fresh_pending_aps_fc_and_factory_reset_unsecured_join() {
        use ieee802154_core::aes_ccm::{ccm_star_encrypt, SecurityLevel};

        let cfg = ZigbeeHostConfig::new(0x1A62, COORD_IEEE, TEST_NWK_KEY, 15);
        let mut host = ZigbeeHost::new(cfg);

        let dev_short = 0x3333u16;
        let dev_ieee = 0x0015_8D00_7777_3333u64;
        let new_tclk: [u8; 16] = [
            0xA1, 0xB2, 0xC3, 0xD4, 0xE5, 0xF6, 0x07, 0x18, 0x29, 0x3A, 0x4B, 0x5C, 0x6D, 0x7E,
            0x8F, 0x90,
        ];
        let post_reset_tclk: [u8; 16] = [0x5A; 16];

        let encrypt_aps_cmd =
            |aps_cnt: u8, aps_fc: u32, key: &[u8; 16], cmd_bytes: &[u8]| -> Vec<u8> {
                let mut aps_hdr = [0u8; 4];
                let hdr_len = ApsHeader::command(aps_cnt, true, true)
                    .try_encode_into(&mut aps_hdr)
                    .unwrap();
                let aux = NwkAuxSecHeader {
                    key_type: ZigbeeKeyType::DataKey,
                    extended_nonce: true,
                    sec_ctrl_upper: 0,
                    frame_counter: aps_fc,
                    source_ieee: Some(dev_ieee),
                    key_seq_num: None,
                };
                let mut aux_crypto = [0u8; 14];
                let aux_len = aux
                    .try_encode_into(aux.sec_ctrl_crypto(), &mut aux_crypto)
                    .unwrap();
                let mut aad = Vec::with_capacity(hdr_len + aux_len);
                aad.extend_from_slice(&aps_hdr[..hdr_len]);
                aad.extend_from_slice(&aux_crypto[..aux_len]);
                let nonce = build_zigbee_nonce(dev_ieee, aps_fc, aux.sec_ctrl_crypto());
                let mut ct = cmd_bytes.to_vec();
                let mut mic = [0u8; 4];
                ccm_star_encrypt(
                    key,
                    &nonce,
                    &aad,
                    &mut ct,
                    SecurityLevel::EncMic32,
                    &mut mic,
                )
                .unwrap();
                let mut out = Vec::new();
                out.extend_from_slice(&aps_hdr[..hdr_len]);
                out.push(aux.sec_ctrl_wire());
                out.extend_from_slice(&aux_crypto[1..aux_len]);
                out.extend_from_slice(&ct);
                out.extend_from_slice(&mic);
                out
            };

        // 1. Device sends Request-Key under ZIGBEE_ALLIANCE_09_KEY with high APS FC = 100.
        host.register_pending_tclk(dev_ieee, new_tclk);
        let req_cmd = RequestKeyCommand {
            key_type: REQUEST_KEY_TYPE_TC_LINK_KEY,
            partner_ieee: None,
        }
        .encode();
        let req_aps = encrypt_aps_cmd(1, 100, &ZIGBEE_ALLIANCE_09_KEY, &req_cmd);
        let req_rx = wrap_device_spinel_data(
            0x1A62,
            dev_short,
            dev_ieee,
            &TEST_NWK_KEY,
            10,
            NwkFrameType::Data,
            &req_aps,
        );
        assert_eq!(
            host.handle_spinel_rx(&req_rx, 1_000).unwrap(),
            HostEvent::TclkRequested {
                src_addr: dev_short,
                device_ieee: dev_ieee,
            }
        );

        // 2. Device switches to new_tclk with a fresh per-link-key APS FC = 1 (< 100) and sends Verify-Key.
        let verify_cmd = VerifyKeyCommand::for_tclk(dev_ieee, &new_tclk).encode();
        let verify_aps = encrypt_aps_cmd(2, 1, &new_tclk, &verify_cmd);
        let verify_rx = wrap_device_spinel_data(
            0x1A62,
            dev_short,
            dev_ieee,
            &TEST_NWK_KEY,
            11,
            NwkFrameType::Data,
            &verify_aps,
        );
        assert_eq!(
            host.handle_spinel_rx(&verify_rx, 2_000).unwrap(),
            HostEvent::TclkVerified {
                device_ieee: dev_ieee,
            }
        );

        // Replaying APS FC = 1 under promoted new_tclk must be rejected as ReplayDetected.
        let replay_rx = wrap_device_spinel_data(
            0x1A62,
            dev_short,
            dev_ieee,
            &TEST_NWK_KEY,
            12,
            NwkFrameType::Data,
            &verify_aps,
        );
        assert_eq!(
            host.handle_spinel_rx(&replay_rx, 3_000),
            Err(HostError::ApsZcl(ApsZclError::ReplayDetected))
        );

        // Next APS FC = 2 under promoted new_tclk succeeds!
        let verify_aps_fc2 = encrypt_aps_cmd(3, 2, &new_tclk, &verify_cmd);
        let verify_rx_fc2 = wrap_device_spinel_data(
            0x1A62,
            dev_short,
            dev_ieee,
            &TEST_NWK_KEY,
            13,
            NwkFrameType::Data,
            &verify_aps_fc2,
        );
        assert_eq!(
            host.handle_spinel_rx(&verify_rx_fc2, 4_000).unwrap(),
            HostEvent::TclkVerified {
                device_ieee: dev_ieee,
            }
        );

        // 3. Device is factory-reset and rejoins via StandardUnsecuredJoin while permit_join is open.
        // Its stale unique device_link_key must be cleared so it can run TCLK Request-Key under
        // ZIGBEE_ALLIANCE_09_KEY instead of being permanently locked out.
        host.permit_join(60, 5_000);
        host.handle_update_device(
            0x2222,
            UpdateDeviceCommand {
                device_ieee: dev_ieee,
                device_short: 0x3334,
                status: UpdateDeviceStatus::StandardUnsecuredJoin,
            },
            5_100,
        )
        .unwrap();

        host.register_pending_tclk(dev_ieee, post_reset_tclk);
        let req_aps_after_reset = encrypt_aps_cmd(4, 1, &ZIGBEE_ALLIANCE_09_KEY, &req_cmd);
        let req_rx_after_reset = wrap_device_spinel_data(
            0x1A62,
            0x3334,
            dev_ieee,
            &TEST_NWK_KEY,
            1,
            NwkFrameType::Data,
            &req_aps_after_reset,
        );
        assert_eq!(
            host.handle_spinel_rx(&req_rx_after_reset, 5_200).unwrap(),
            HostEvent::TclkRequested {
                src_addr: 0x3334,
                device_ieee: dev_ieee,
            }
        );
    }

    #[test]
    fn loop9_bind_short_to_ieee_evicts_stale_routing_and_src_match_entries() {
        let mut cfg = ZigbeeHostConfig::new(0x1A62, COORD_IEEE, TEST_NWK_KEY, 15);
        cfg.max_end_device_children = 2;
        let mut host = ZigbeeHost::new(cfg);
        host.permit_join(60, 1_000);

        let dev_ieee = 0x0015_8D00_8888_1234u64;
        let old_short = 0x1000u16;
        let new_short = 0x4444u16;

        // Direct RFD association binds dev_ieee -> old_short (0x1000) and queues indirect AssocRsp.
        let assoc_payload = [MAC_CMD_ASSOCIATION_REQUEST, 0b1000_0000];
        let builder = FrameBuilder {
            fcf: FrameControl {
                frame_type: FrameType::MacCommand,
                security_enabled: false,
                frame_pending: false,
                ack_request: true,
                pan_id_compression: false,
                seq_num_suppression: false,
                ie_present: false,
                dst_addr_mode: AddrMode::Short,
                frame_version: FrameVersion::Ieee2003,
                src_addr_mode: AddrMode::Extended,
            },
            seq_num: Some(1),
            dst_pan_id: Some(0x1A62),
            dst_addr: Addr::Short(COORDINATOR_SHORT_ADDR),
            src_pan_id: Some(0xFFFF),
            src_addr: Addr::Extended(dev_ieee),
            aux_security: None,
            header_ies: &[],
            payload: &assoc_payload,
        };
        let mut psdu = [0u8; MAX_PSDU_LEN];
        let psdu_len = build_frame(&builder, &mut psdu).unwrap();
        let sp = SpinelFrame {
            header: SpinelHeader::new(Iid::Zigbee, 0),
            cmd: SpinelCmd::PropValueIs,
            prop: Some(SpinelProp::StreamRaw),
            payload: &psdu[..psdu_len],
        };
        let mut raw = vec![0u8; psdu_len + 16];
        let sp_len = encode_spinel_frame(&sp, &mut raw).unwrap();
        raw.truncate(sp_len);
        assert_eq!(
            host.handle_spinel_rx(&raw, 1_500).unwrap(),
            HostEvent::AssociationResponded {
                device_ieee: dev_ieee,
                assigned_short: old_short,
                status: MAC_ASSOC_STATUS_SUCCESS,
            }
        );

        // Populate neighbor, source_route, and link_cost for old_short.
        let ls = build_link_status_cmd(
            &[LinkStatusEntry {
                neighbor_addr: COORDINATOR_SHORT_ADDR,
                incoming_cost: 2,
                outgoing_cost: 3,
            }],
            true,
            true,
        );
        let ls_rx = wrap_device_spinel_data(
            0x1A62,
            old_short,
            dev_ieee,
            &TEST_NWK_KEY,
            1,
            NwkFrameType::Command,
            &ls,
        );
        host.handle_spinel_rx(&ls_rx, 1_600).unwrap();

        let rr = [NWK_CMD_ROUTE_RECORD, 1, 0x22, 0x22];
        let rr_rx = wrap_device_spinel_data(
            0x1A62,
            old_short,
            dev_ieee,
            &TEST_NWK_KEY,
            2,
            NwkFrameType::Command,
            &rr,
        );
        host.handle_spinel_rx(&rr_rx, 1_700).unwrap();

        assert!(host.neighbors().get(old_short).is_some());
        assert!(host.source_routes().get(old_short).is_some());
        assert_eq!(host.neighbor_link_cost(old_short), Some((2, 3)));
        host.enqueue_indirect_tx_at(dev_ieee, vec![0xCC, 0xDD], 1_750);
        let _ = host.tick(1_800);

        // Now dev_ieee announces new_short (0x4444) via ZDO Device_annce -> triggers bind_short_to_ieee.
        let mut aps_buf = [0u8; 32];
        let hdr_len = ApsHeader::zdo(ApsDeliveryMode::Unicast, ZDO_DEVICE_ANNCE, 10, false)
            .try_encode_into(&mut aps_buf)
            .unwrap();
        let annce = DeviceAnnce {
            tsn: 1,
            nwk_addr: new_short,
            ieee_addr: dev_ieee,
            capability: 0b1000_0000,
        }
        .encode();
        aps_buf[hdr_len..hdr_len + annce.len()].copy_from_slice(&annce);
        let annce_rx = wrap_device_spinel_data(
            0x1A62,
            new_short,
            dev_ieee,
            &TEST_NWK_KEY,
            3,
            NwkFrameType::Data,
            &aps_buf[..hdr_len + annce.len()],
        );
        host.handle_spinel_rx(&annce_rx, 1_900).unwrap();

        // Stale old_short state must be purged and MacSrcMatchShortEntries remove emitted.
        assert!(host.neighbors().get(old_short).is_none());
        assert!(host.source_routes().get(old_short).is_none());
        assert_eq!(host.neighbor_link_cost(old_short), None);
        assert_eq!(host.short_to_ieee(old_short), None);
        assert_eq!(host.short_to_ieee(new_short), Some(dev_ieee));

        let tx_frames = host.tick(2_000);
        let saw_short_remove = tx_frames.iter().any(|f| {
            let sp = decode_spinel_frame(f).unwrap();
            sp.cmd == SpinelCmd::PropValueRemove
                && sp.prop == Some(SpinelProp::MacSrcMatchShortEntries)
                && sp.payload == old_short.to_le_bytes()
        });
        assert!(
            saw_short_remove,
            "expected MacSrcMatchShortEntries remove for evicted old_short"
        );
    }

    #[test]
    fn loop9_multihop_route_request_reply_uses_mac_relay_dst_and_nwk_originator_dst() {
        let cfg = ZigbeeHostConfig::new(0x1A62, COORD_IEEE, TEST_NWK_KEY, 15);
        let mut host = ZigbeeHost::new(cfg);

        let originator_short = 0x5555u16;
        let relay_short = 0x2222u16;
        let relay_ieee = 0x0015_8D00_AAAA_2222u64;

        let req_bytes = build_route_request_cmd(&RouteRequestCmd {
            options: 0,
            route_req_id: 0x42,
            dst_addr: COORDINATOR_SHORT_ADDR,
            path_cost: 3,
            dst_ieee: None,
        });
        let nwk_hdr = NwkHeader {
            frame_ctrl: NwkFrameControl::command_secured(),
            dst_addr: COORDINATOR_SHORT_ADDR,
            src_addr: originator_short,
            radius: 10,
            seq_num: 9,
            dst_ieee: None,
            src_ieee: None,
            multicast_ctrl: None,
            source_route: None,
        };
        let aux = NwkAuxSecHeader::network_key(1, relay_ieee, 0);
        let enc_nwk = encrypt_nwk_frame(&nwk_hdr, &aux, &req_bytes, &TEST_NWK_KEY).unwrap();

        // MAC src_addr is the 1-hop relaying router (relay_short), distinct from NWK originator_short.
        let mac_builder = FrameBuilder {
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
            seq_num: Some(12),
            dst_pan_id: Some(0x1A62),
            dst_addr: Addr::Short(COORDINATOR_SHORT_ADDR),
            src_pan_id: None,
            src_addr: Addr::Short(relay_short),
            aux_security: None,
            header_ies: &[],
            payload: &enc_nwk,
        };
        let mut psdu = [0u8; MAX_PSDU_LEN];
        let psdu_len = build_frame(&mac_builder, &mut psdu).unwrap();
        let sp = SpinelFrame {
            header: SpinelHeader::new(Iid::Zigbee, 0),
            cmd: SpinelCmd::PropValueIs,
            prop: Some(SpinelProp::StreamRaw),
            payload: &psdu[..psdu_len],
        };
        let mut raw = vec![0u8; psdu_len + 16];
        let sp_len = encode_spinel_frame(&sp, &mut raw).unwrap();
        raw.truncate(sp_len);

        assert_eq!(
            host.handle_spinel_rx(&raw, 1_000).unwrap(),
            HostEvent::NwkCommand {
                src_addr: originator_short,
                cmd_id: NWK_CMD_ROUTE_REQUEST,
            }
        );

        let tx_frames = host.tick(1_100);
        assert_eq!(tx_frames.len(), 1);
        let sp_out = decode_spinel_frame(&tx_frames[0]).unwrap();
        let mac_out = parse_frame(sp_out.payload).unwrap();
        assert_eq!(mac_out.prefix.dst_addr, Addr::Short(relay_short));

        let dec = decrypt_nwk_frame(mac_out.payload, &TEST_NWK_KEY, Some(COORD_IEEE)).unwrap();
        assert_eq!(dec.header.dst_addr, originator_short);
        let reply = parse_route_reply_cmd(&dec.payload).unwrap();
        assert_eq!(reply.route_req_id, 0x42);
        assert_eq!(reply.originator_addr, originator_short);
        assert_eq!(reply.responder_addr, COORDINATOR_SHORT_ADDR);
    }

    #[test]
    fn loop9_storm_shaper_enqueue_unicast_prunes_verification_and_confirm_clears_in_flight_probe() {
        let mut shaper = StormShaper::new(StormShaperConfig::default());
        shaper.register_group(0x1001, [0x2001, 0x2002]);
        shaper.set_verification_sweep(true, 150_000, 25_000);

        // Emit groupcast ON at t = 100_000 -> schedules probes at 250_000 (0x2001) and 275_000 (0x2002).
        assert!(shaper.enqueue_light_on_off(0x2001, true, 0));
        assert!(shaper.enqueue_light_on_off(0x2002, true, 1_000));
        let gc = shaper.tick(100_000);
        assert_eq!(
            gc,
            vec![ScheduledTx::GroupcastOnOff {
                group_id: 0x1001,
                on: true,
            }]
        );
        assert_eq!(shaper.pending_verifications(), 2);

        // 1. Direct enqueue_unicast on CLUSTER_ON_OFF for 0x2001 prunes its pending verification.
        let zcl_off = build_zcl_on_off(1, OnOffCmd::Off);
        shaper.enqueue_unicast(0x2001, 1, 1, CLUSTER_ON_OFF, PROFILE_HA, zcl_off);
        assert_eq!(shaper.pending_verifications(), 1);

        // Drain the unicast for 0x2001 and ACK it.
        let u1 = shaper.tick(120_000);
        assert_eq!(u1.len(), 1);
        match &u1[0] {
            ScheduledTx::Unicast(u) => {
                assert_eq!(u.dst_addr, 0x2001);
                assert!(shaper.on_aps_ack(u.dst_addr, u.aps_counter));
            }
            other => panic!("expected unicast for 0x2001, got {other:?}"),
        }

        // At 0x2001's old verification due time (250_000) -> no probe emitted!
        assert!(shaper.tick(250_000).is_empty());

        // 2. At 0x2002's verification due time (275_000) -> ReadAttributes probe fires and is in_flight.
        let probe = shaper.tick(275_000);
        assert_eq!(probe.len(), 1);
        match &probe[0] {
            ScheduledTx::Unicast(u) => assert_eq!(u.dst_addr, 0x2002),
            other => panic!("expected verification probe for 0x2002, got {other:?}"),
        }
        assert_eq!(shaper.in_flight_count(), 1);

        // Confirm 0x2002's state WITHOUT an APS ACK for the probe -> must remove the in-flight probe
        // so it is never retried after the retry timeout!
        shaper.confirm_light_state(0x2002, true, 280_000);
        assert_eq!(shaper.pending_verifications(), 0);
        assert_eq!(shaper.in_flight_count(), 0);
        assert!(shaper.tick(5_000_000).is_empty());
    }

    #[test]
    fn loop11_update_device_rejects_public_key_for_device_left_and_provisioned_target() {
        let cfg = ZigbeeHostConfig::new(0x1A62, COORD_IEEE, TEST_NWK_KEY, 15);
        let mut host = ZigbeeHost::new(cfg);

        let attacker_short = 0x6601u16;
        let attacker_ieee = 0x0015_8D00_BAD0_0001u64;
        let victim_short = 0x4401u16;
        let victim_ieee = 0x0015_8D00_AAAA_4401u64;
        let victim_tclk = [0x33u8; 16];
        host.register_pending_tclk(victim_ieee, victim_tclk);
        let (ok, _) = host
            .handle_tclk_verify_key(
                victim_short,
                &VerifyKeyCommand::for_tclk(victim_ieee, &victim_tclk),
            )
            .unwrap();
        assert!(ok);
        host.restore_incoming_frame_counters(&[(victim_ieee, 42)]);

        // 1. Unprovisioned attacker encrypting Update-Device(DeviceLeft) with public
        //    ZIGBEE_ALLIANCE_09_KEY MUST be rejected with SecurityNotEnabled.
        let fake_left = UpdateDeviceCommand {
            device_ieee: victim_ieee,
            device_short: victim_short,
            status: UpdateDeviceStatus::DeviceLeft,
        };
        let left_aps = encrypt_aps_cmd_for_test(
            1,
            1,
            attacker_ieee,
            false,
            &ZIGBEE_ALLIANCE_09_KEY,
            &fake_left.encode(),
        );
        let left_rx = wrap_device_spinel_data(
            0x1A62,
            attacker_short,
            attacker_ieee,
            &TEST_NWK_KEY,
            1,
            NwkFrameType::Data,
            &left_aps,
        );
        assert_eq!(
            host.handle_spinel_rx(&left_rx, 1_000),
            Err(HostError::ApsZcl(ApsZclError::SecurityNotEnabled))
        );
        assert_eq!(host.device_link_key(victim_ieee), victim_tclk);
        assert!(host
            .export_incoming_frame_counters()
            .contains(&(victim_ieee, 42)));

        // 2. Unprovisioned attacker encrypting Update-Device(TrustCenterRejoin) for a provisioned
        //    target with public ZIGBEE_ALLIANCE_09_KEY MUST also be rejected.
        let fake_tcr = UpdateDeviceCommand {
            device_ieee: victim_ieee,
            device_short: victim_short,
            status: UpdateDeviceStatus::TrustCenterRejoin,
        };
        let tcr_aps = encrypt_aps_cmd_for_test(
            2,
            2,
            attacker_ieee,
            false,
            &ZIGBEE_ALLIANCE_09_KEY,
            &fake_tcr.encode(),
        );
        let tcr_rx = wrap_device_spinel_data(
            0x1A62,
            attacker_short,
            attacker_ieee,
            &TEST_NWK_KEY,
            2,
            NwkFrameType::Data,
            &tcr_aps,
        );
        assert_eq!(
            host.handle_spinel_rx(&tcr_rx, 2_000),
            Err(HostError::ApsZcl(ApsZclError::SecurityNotEnabled))
        );
        assert!(host.tick(2_000).is_empty());

        // 3. Provisioned router encrypting Update-Device(DeviceLeft) with its unique link key succeeds.
        let router_short = 0x2201u16;
        let router_ieee = 0x0015_8D00_BBBB_2201u64;
        let router_tclk = [0x88u8; 16];
        host.register_pending_tclk(router_ieee, router_tclk);
        let (ok, _) = host
            .handle_tclk_verify_key(
                router_short,
                &VerifyKeyCommand::for_tclk(router_ieee, &router_tclk),
            )
            .unwrap();
        assert!(ok);
        let auth_left_aps =
            encrypt_aps_cmd_for_test(3, 1, router_ieee, false, &router_tclk, &fake_left.encode());
        let auth_left_rx = wrap_device_spinel_data(
            0x1A62,
            router_short,
            router_ieee,
            &TEST_NWK_KEY,
            1,
            NwkFrameType::Data,
            &auth_left_aps,
        );
        assert_eq!(
            host.handle_spinel_rx(&auth_left_rx, 3_000).unwrap(),
            HostEvent::DeviceLeft {
                short_addr: victim_short,
                ieee: victim_ieee,
            }
        );
        assert_eq!(host.device_link_key(victim_ieee), ZIGBEE_ALLIANCE_09_KEY);
    }

    #[test]
    fn loop11_bind_short_to_ieee_cleans_displaced_old_ieee_routing_and_src_match() {
        let mut cfg = ZigbeeHostConfig::new(0x1A62, COORD_IEEE, TEST_NWK_KEY, 15);
        cfg.max_end_device_children = 4;
        let mut host = ZigbeeHost::new(cfg);
        host.permit_join(60, 0);

        let shared_short = 0x4444u16;
        let old_ieee = 0x0015_8D00_1111_0001u64;
        let new_ieee = 0x0015_8D00_2222_0002u64;

        // Bind old_ieee to shared_short via DeviceAnnce, seed neighbor, link cost, source route,
        // and queue an indirect TX frame for old_ieee.
        let annce_old = DeviceAnnce {
            tsn: 1,
            nwk_addr: shared_short,
            ieee_addr: old_ieee,
            capability: 0b0000_0000,
        };
        let mut aps_old =
            ApsHeader::zdo(ApsDeliveryMode::Broadcast, ZDO_DEVICE_ANNCE, 1, false).encode();
        aps_old.extend_from_slice(&annce_old.encode());
        let rx_old = wrap_device_spinel_data(
            0x1A62,
            shared_short,
            old_ieee,
            &TEST_NWK_KEY,
            1,
            NwkFrameType::Data,
            &aps_old,
        );
        host.handle_spinel_rx(&rx_old, 1_000).unwrap();

        let ls_payload = build_link_status_cmd(
            &[LinkStatusEntry {
                neighbor_addr: COORDINATOR_SHORT_ADDR,
                incoming_cost: 2,
                outgoing_cost: 3,
            }],
            true,
            true,
        );
        let ls_rx = wrap_device_spinel_data(
            0x1A62,
            shared_short,
            old_ieee,
            &TEST_NWK_KEY,
            2,
            NwkFrameType::Command,
            &ls_payload,
        );
        host.handle_spinel_rx(&ls_rx, 1_100).unwrap();

        let rr_payload = [NWK_CMD_ROUTE_RECORD, 1, 0x99, 0x99];
        let rr_rx = wrap_device_spinel_data(
            0x1A62,
            shared_short,
            old_ieee,
            &TEST_NWK_KEY,
            3,
            NwkFrameType::Command,
            &rr_payload,
        );
        host.handle_spinel_rx(&rr_rx, 1_200).unwrap();

        host.enqueue_indirect_tx(old_ieee, vec![0xAA; 16]);
        let _ = host.tick(1_300);

        assert_eq!(host.short_to_ieee(shared_short), Some(old_ieee));
        assert!(host.neighbors().get(shared_short).is_some());
        assert!(host.source_routes().get(shared_short).is_some());
        assert_eq!(host.neighbor_link_cost(shared_short), Some((2, 3)));

        // Now new_ieee takes over shared_short via handle_update_device (router-mediated join).
        let upd_new = UpdateDeviceCommand {
            device_ieee: new_ieee,
            device_short: shared_short,
            status: UpdateDeviceStatus::StandardUnsecuredJoin,
        };
        host.handle_update_device(0x2222, upd_new, 2_000).unwrap();

        assert_eq!(host.short_to_ieee(shared_short), Some(new_ieee));
        assert!(
            host.neighbors().get(shared_short).is_none(),
            "displaced old_ieee neighbor entry must be evicted"
        );
        assert!(
            host.source_routes().get(shared_short).is_none(),
            "displaced old_ieee source route must be evicted"
        );
        assert_eq!(
            host.neighbor_link_cost(shared_short),
            None,
            "displaced old_ieee link cost must be evicted"
        );

        let frames = host.tick(2_000);
        let removed_short_match = frames.iter().any(|raw| {
            let sp = decode_spinel_frame(raw).unwrap();
            sp.cmd == SpinelCmd::PropValueRemove
                && sp.prop == Some(SpinelProp::MacSrcMatchShortEntries)
                && sp.payload == shared_short.to_le_bytes()
        });
        assert!(
            removed_short_match,
            "displaced old_ieee with queued indirect TX must emit MacSrcMatchShortEntries remove"
        );
    }

    #[test]
    fn loop11_purge_device_state_does_not_clobber_reassigned_short_addr() {
        let cfg = ZigbeeHostConfig::new(0x1A62, COORD_IEEE, TEST_NWK_KEY, 15);
        let mut host = ZigbeeHost::new(cfg);

        let shared_short = 0x5555u16;
        let old_ieee = 0x0015_8D00_AAAA_5555u64;
        let new_ieee = 0x0015_8D00_BBBB_5555u64;
        let old_tclk = [0x11u8; 16];
        host.register_pending_tclk(old_ieee, old_tclk);
        let (ok, _) = host
            .handle_tclk_verify_key(
                shared_short,
                &VerifyKeyCommand::for_tclk(old_ieee, &old_tclk),
            )
            .unwrap();
        assert!(ok);

        // new_ieee currently owns shared_short with neighbor, link cost, and source route.
        let annce = DeviceAnnce {
            tsn: 1,
            nwk_addr: shared_short,
            ieee_addr: new_ieee,
            capability: 0b0000_1110,
        };
        let mut aps =
            ApsHeader::zdo(ApsDeliveryMode::Broadcast, ZDO_DEVICE_ANNCE, 1, false).encode();
        aps.extend_from_slice(&annce.encode());
        let rx = wrap_device_spinel_data(
            0x1A62,
            shared_short,
            new_ieee,
            &TEST_NWK_KEY,
            1,
            NwkFrameType::Data,
            &aps,
        );
        host.handle_spinel_rx(&rx, 1_000).unwrap();

        let ls_payload = build_link_status_cmd(
            &[LinkStatusEntry {
                neighbor_addr: COORDINATOR_SHORT_ADDR,
                incoming_cost: 1,
                outgoing_cost: 2,
            }],
            true,
            true,
        );
        let ls_rx = wrap_device_spinel_data(
            0x1A62,
            shared_short,
            new_ieee,
            &TEST_NWK_KEY,
            2,
            NwkFrameType::Command,
            &ls_payload,
        );
        host.handle_spinel_rx(&ls_rx, 1_100).unwrap();

        let rr_payload = [NWK_CMD_ROUTE_RECORD, 1, 0x33, 0x33];
        let rr_rx = wrap_device_spinel_data(
            0x1A62,
            shared_short,
            new_ieee,
            &TEST_NWK_KEY,
            3,
            NwkFrameType::Command,
            &rr_payload,
        );
        host.handle_spinel_rx(&rr_rx, 1_200).unwrap();

        // Delayed DeviceLeft arrives for old_ieee carrying stale shared_short.
        host.handle_update_device(
            0x2222,
            UpdateDeviceCommand {
                device_ieee: old_ieee,
                device_short: shared_short,
                status: UpdateDeviceStatus::DeviceLeft,
            },
            2_000,
        )
        .unwrap();

        // old_ieee's key is purged, but new_ieee's mapping & routing at shared_short MUST survive!
        assert_eq!(host.device_link_key(old_ieee), ZIGBEE_ALLIANCE_09_KEY);
        assert_eq!(host.short_to_ieee(shared_short), Some(new_ieee));
        assert!(host.neighbors().get(shared_short).is_some());
        assert!(host.source_routes().get(shared_short).is_some());
        assert_eq!(host.neighbor_link_cost(shared_short), Some((1, 2)));
    }

    #[test]
    fn loop11_rfd_migration_to_router_same_short_clears_stale_neighbor_and_route() {
        let mut cfg = ZigbeeHostConfig::new(0x1A62, COORD_IEEE, TEST_NWK_KEY, 15);
        cfg.max_end_device_children = 4;
        let mut host = ZigbeeHost::new(cfg);
        host.permit_join(60, 0);

        let rfd_ieee = 0x0015_8D00_CCCC_0001u64;
        // Directly associate RFD with coordinator to populate end_device_children.
        let assoc_req_payload = [MAC_CMD_ASSOCIATION_REQUEST, 0x80]; // RFD (device_type=0, allocate_addr=1)
        let mac_builder = FrameBuilder {
            fcf: FrameControl {
                frame_type: FrameType::MacCommand,
                security_enabled: false,
                frame_pending: false,
                ack_request: true,
                pan_id_compression: false,
                seq_num_suppression: false,
                ie_present: false,
                dst_addr_mode: AddrMode::Short,
                frame_version: FrameVersion::Ieee2003,
                src_addr_mode: AddrMode::Extended,
            },
            seq_num: Some(1),
            dst_pan_id: Some(0x1A62),
            dst_addr: Addr::Short(COORDINATOR_SHORT_ADDR),
            src_pan_id: Some(0xFFFF),
            src_addr: Addr::Extended(rfd_ieee),
            aux_security: None,
            header_ies: &[],
            payload: &assoc_req_payload,
        };
        let mut psdu = [0u8; MAX_PSDU_LEN];
        let psdu_len = build_frame(&mac_builder, &mut psdu).unwrap();
        let sp = SpinelFrame {
            header: SpinelHeader::new(Iid::Zigbee, 0),
            cmd: SpinelCmd::PropValueIs,
            prop: Some(SpinelProp::StreamRaw),
            payload: &psdu[..psdu_len],
        };
        let mut raw = vec![0u8; psdu_len + 16];
        let sp_len = encode_spinel_frame(&sp, &mut raw).unwrap();
        raw.truncate(sp_len);
        let rfd_short = match host.handle_spinel_rx(&raw, 500).unwrap() {
            HostEvent::AssociationResponded { assigned_short, .. } => assigned_short,
            other => panic!("expected AssociationResponded, got {other:?}"),
        };
        let _ = host.tick(500);

        // Populate neighbor, link cost, and source route at rfd_short.
        let ls_payload = build_link_status_cmd(
            &[LinkStatusEntry {
                neighbor_addr: COORDINATOR_SHORT_ADDR,
                incoming_cost: 2,
                outgoing_cost: 2,
            }],
            true,
            true,
        );
        let ls_rx = wrap_device_spinel_data(
            0x1A62,
            rfd_short,
            rfd_ieee,
            &TEST_NWK_KEY,
            1,
            NwkFrameType::Command,
            &ls_payload,
        );
        host.handle_spinel_rx(&ls_rx, 1_000).unwrap();

        let rr_payload = [NWK_CMD_ROUTE_RECORD, 1, 0x88, 0x88];
        let rr_rx = wrap_device_spinel_data(
            0x1A62,
            rfd_short,
            rfd_ieee,
            &TEST_NWK_KEY,
            2,
            NwkFrameType::Command,
            &rr_payload,
        );
        host.handle_spinel_rx(&rr_rx, 1_100).unwrap();

        assert!(host.neighbors().get(rfd_short).is_some());
        assert!(host.source_routes().get(rfd_short).is_some());
        assert_eq!(host.neighbor_link_cost(rfd_short), Some((2, 2)));

        // Migrate RFD to a router keeping the exact same rfd_short via TrustCenterRejoin.
        host.handle_update_device(
            0x2222,
            UpdateDeviceCommand {
                device_ieee: rfd_ieee,
                device_short: rfd_short,
                status: UpdateDeviceStatus::TrustCenterRejoin,
            },
            2_000,
        )
        .unwrap();

        assert!(
            host.source_routes().get(rfd_short).is_none(),
            "stale source route must be cleared on router migration with same short addr"
        );
        assert!(
            host.neighbors().get(rfd_short).is_none(),
            "stale direct-child neighbor entry must be cleared on router migration"
        );
        assert_eq!(
            host.neighbor_link_cost(rfd_short),
            None,
            "stale direct-child link cost must be cleared on router migration"
        );
    }

    #[test]
    fn loop11_nwk_aux_sec_header_clears_extended_nonce_without_source_ieee() {
        let aux = NwkAuxSecHeader {
            key_type: ZigbeeKeyType::NetworkKey,
            extended_nonce: true,
            sec_ctrl_upper: 0,
            frame_counter: 0x0102_0304,
            source_ieee: None,
            key_seq_num: Some(7),
        };
        assert_eq!(
            aux.sec_ctrl_wire() & 0x20,
            0,
            "extended_nonce bit must be 0 when source_ieee is None"
        );
        assert_eq!(
            aux.sec_ctrl_crypto() & 0x20,
            0,
            "crypto sec_ctrl extended_nonce bit must also be 0 when source_ieee is None"
        );
        assert_eq!(aux.encoded_len(), 6);
        let wire = aux.encode_wire();
        assert_eq!(wire.len(), 6);
        let (parsed, consumed) = NwkAuxSecHeader::parse(&wire).unwrap();
        assert_eq!(consumed, 6);
        assert!(!parsed.extended_nonce);
        assert_eq!(parsed.source_ieee, None);
        assert_eq!(parsed.frame_counter, 0x0102_0304);
        assert_eq!(parsed.key_seq_num, Some(7));
    }

    #[test]
    fn loop11_storm_shaper_group_safety_probe_counter_clear_and_ep_isolation() {
        // 1. P1 #7: group_safe_two_pointer must refuse partial groupcast when a cached non-target
        //    member has (a) queued CLUSTER_ON_OFF unicast, (b) in-flight CLUSTER_ON_OFF unicast
        //    with last_tx_us >= updated_at_us, or (c) pending verification with opposite expected_on.
        {
            let mut shaper = StormShaper::new(StormShaperConfig::default());
            shaper.register_group(0x1001, [0x3001, 0x3002, 0x3003]);
            shaper.update_light_state_at(0x3003, true, 1_000);

            // (a) Queued CLUSTER_ON_OFF unicast for 0x3003 -> blocks groupcast ON for [0x3001, 0x3002].
            let zcl_off = build_zcl_on_off(1, OnOffCmd::Off);
            shaper.enqueue_unicast(0x3003, 1, 1, CLUSTER_ON_OFF, PROFILE_HA, zcl_off);
            assert!(shaper.enqueue_light_on_off(0x3001, true, 2_000));
            assert!(shaper.enqueue_light_on_off(0x3002, true, 2_500));
            let out = shaper.tick(102_000);
            assert!(
                !out.iter()
                    .any(|t| matches!(t, ScheduledTx::GroupcastOnOff { .. })),
                "queued CLUSTER_ON_OFF unicast for non-target member must block partial groupcast"
            );

            // (b) Now 0x3003's CLUSTER_ON_OFF unicast was just transmitted at t=102_000 (>= updated_at_us=1_000)
            //     and is in-flight! Drain the other two unicasts, then try partial groupcast again.
            let _ = shaper.tick(150_000);
            let _ = shaper.tick(200_000);
            assert!(shaper.enqueue_light_on_off(0x3001, true, 210_000));
            assert!(shaper.enqueue_light_on_off(0x3002, true, 211_000));
            let out2 = shaper.tick(310_000);
            assert!(
                !out2
                    .iter()
                    .any(|t| matches!(t, ScheduledTx::GroupcastOnOff { .. })),
                "in-flight CLUSTER_ON_OFF unicast with last_tx_us >= updated_at_us must block partial groupcast"
            );
        }

        // (c) Pending verification with expected_on != target_on blocks partial groupcast.
        {
            let mut shaper = StormShaper::new(StormShaperConfig::default());
            shaper.register_group(0x1001, [0x3001, 0x3002, 0x3003]);
            shaper.register_group(0x1002, [0x3003, 0x3004]);
            shaper.set_verification_sweep(true, 1_000_000, 50_000);

            // Groupcast OFF to group 0x1002 -> schedules pending verification (expected_on = false) for 0x3003.
            assert!(shaper.enqueue_light_on_off(0x3003, false, 0));
            assert!(shaper.enqueue_light_on_off(0x3004, false, 1_000));
            let gc_off = shaper.tick(100_000);
            assert_eq!(
                gc_off,
                vec![ScheduledTx::GroupcastOnOff {
                    group_id: 0x1002,
                    on: false,
                }]
            );
            // Stale cache still says 0x3003 is ON (updated_at_us = 100_000).
            shaper.update_light_state_at(0x3003, true, 100_000);
            assert!(shaper.enqueue_light_on_off(0x3001, true, 110_000));
            assert!(shaper.enqueue_light_on_off(0x3002, true, 111_000));
            let out = shaper.tick(210_000);
            assert!(
                !out.iter()
                    .any(|t| matches!(t, ScheduledTx::GroupcastOnOff { .. })),
                "pending verification with opposite expected_on must block partial groupcast"
            );
        }

        // 2. P1 #8 & P2 #27: on_aps_ack clears probe_aps_counter so counter wraparound cannot
        //    alias an unrelated in-flight frame; enqueue_unicast on dst_ep != 1 preserves ep 1 verification.
        {
            let mut shaper = StormShaper::new(StormShaperConfig::default());
            shaper.register_group(0x2001, [0x4001, 0x4002]);
            shaper.set_verification_sweep(true, 150_000, 50_000);

            assert!(shaper.enqueue_light_on_off(0x4001, true, 0));
            assert!(shaper.enqueue_light_on_off(0x4002, true, 1_000));
            let _ = shaper.tick(100_000);
            assert_eq!(shaper.pending_verifications(), 2);

            // P2 #27: Unicast CLUSTER_ON_OFF to endpoint 2 MUST NOT prune endpoint 1's verification!
            let zcl_ep2 = build_zcl_on_off(1, OnOffCmd::Off);
            shaper.enqueue_unicast(0x4001, 2, 1, CLUSTER_ON_OFF, PROFILE_HA, zcl_ep2);
            assert_eq!(
                shaper.pending_verifications(),
                2,
                "CLUSTER_ON_OFF unicast to dst_ep != 1 must not prune ep 1 pending verification"
            );
            // Drain and ACK ep 2 unicast.
            let ep2_tx = shaper.tick(110_000);
            assert_eq!(ep2_tx.len(), 1);
            if let ScheduledTx::Unicast(u) = &ep2_tx[0] {
                assert!(shaper.on_aps_ack(u.dst_addr, u.aps_counter));
            } else {
                panic!("expected ep 2 unicast");
            }

            // Fire verification probe for 0x4001 at t = 250_000.
            let probe_out = shaper.tick(250_000);
            assert_eq!(probe_out.len(), 1);
            let probe_cnt = match &probe_out[0] {
                ScheduledTx::Unicast(u) => {
                    assert_eq!(u.dst_addr, 0x4001);
                    u.aps_counter
                }
                other => panic!("expected verification probe, got {other:?}"),
            };

            // APS-ACK the probe (ZCL ReadAttributesResponse hasn't arrived yet).
            assert!(shaper.on_aps_ack(0x4001, probe_cnt));
            assert_eq!(shaper.in_flight_count(), 0);
            assert_eq!(shaper.pending_verifications(), 2);

            // Wrap APS counter 255 times so the next allocated counter equals `probe_cnt`.
            for _ in 0..255 {
                let _ = shaper.alloc_aps_counter();
            }
            // Enqueue an unrelated LevelControl unicast to 0x4001 -> gets the same `probe_cnt`!
            shaper.enqueue_unicast(0x4001, 1, 1, 0x0008, PROFILE_HA, vec![0x01, 0x02, 0x00]);
            let lvl_out = shaper.tick(280_000);
            assert_eq!(lvl_out.len(), 1);
            if let ScheduledTx::Unicast(u) = &lvl_out[0] {
                assert_eq!(u.aps_counter, probe_cnt);
            } else {
                panic!("expected LevelControl unicast");
            }
            assert_eq!(shaper.in_flight_count(), 1);

            // Now ZCL ReadAttributesResponse confirms 0x4001 -> MUST NOT remove the unrelated
            // in-flight LevelControl transaction that reused `probe_cnt`!
            shaper.confirm_light_state(0x4001, true, 285_000);
            assert_eq!(shaper.pending_verifications(), 1);
            assert_eq!(
                shaper.in_flight_count(),
                1,
                "confirm_light_state must not delete unrelated in-flight frame after probe APS ACK"
            );
        }
    }

    #[test]
    fn loop12_coalesce_polarity_evicts_contradicting_known_light_states() {
        let mut shaper = StormShaper::new(StormShaperConfig::default());
        shaper.register_group(0x1010, [0x5011, 0x5012, 0x5013]);

        // 1. Unicast path: fast toggle-back after flush must NOT be deduplicated by stale cache.
        shaper.confirm_light_state(0x5001, true, 0);
        assert!(shaper.enqueue_light_on_off(0x5001, false, 10_000));
        let off_tx = shaper.tick(110_000);
        assert_eq!(off_tx.len(), 1);
        assert!(matches!(&off_tx[0], ScheduledTx::Unicast(u) if u.dst_addr == 0x5001));

        // Immediately toggle back ON within state_ttl_us -> must NOT be deduplicated!
        assert!(
            shaper.enqueue_light_on_off(0x5001, true, 120_000),
            "fast toggle-back ON after unicast OFF flush must not be deduplicated"
        );
        let on_tx = shaper.tick(220_000);
        assert_eq!(on_tx.len(), 1);
        assert!(matches!(&on_tx[0], ScheduledTx::Unicast(u) if u.dst_addr == 0x5001));

        // 2. Groupcast path: full OFF groupcast evicts stale ON cache so a subsequent partial ON
        //    neither deduplicates nor emits a groupcast that would clobber the 3rd member.
        shaper.confirm_light_state(0x5011, true, 300_000);
        shaper.confirm_light_state(0x5012, true, 300_000);
        shaper.confirm_light_state(0x5013, true, 300_000);

        assert!(shaper.enqueue_light_on_off(0x5011, false, 310_000));
        assert!(shaper.enqueue_light_on_off(0x5012, false, 310_000));
        assert!(shaper.enqueue_light_on_off(0x5013, false, 310_000));
        let gc_off = shaper.tick(410_000);
        assert_eq!(
            gc_off,
            vec![ScheduledTx::GroupcastOnOff {
                group_id: 0x1010,
                on: false,
            }]
        );

        // Immediately toggle 2 of 3 members back ON (within state_ttl_us).
        assert!(
            shaper.enqueue_light_on_off(0x5011, true, 420_000),
            "0x5011 must not be deduplicated by stale pre-groupcast ON state"
        );
        assert!(
            shaper.enqueue_light_on_off(0x5012, true, 420_000),
            "0x5012 must not be deduplicated by stale pre-groupcast ON state"
        );
        let partial_on = shaper.tick(520_000);
        assert!(
            !partial_on
                .iter()
                .any(|tx| matches!(tx, ScheduledTx::GroupcastOnOff { .. })),
            "partial ON after opposite groupcast must not emit a groupcast that clobbers 0x5013: {partial_on:?}"
        );
        let mut unicast_dsts: Vec<u16> = partial_on
            .iter()
            .filter_map(|tx| match tx {
                ScheduledTx::Unicast(u) => Some(u.dst_addr),
                _ => None,
            })
            .collect();
        // Drain any paced second unicast.
        let more = shaper.tick(600_000);
        for tx in more {
            if let ScheduledTx::Unicast(u) = tx {
                unicast_dsts.push(u.dst_addr);
            }
        }
        unicast_dsts.sort_unstable();
        assert_eq!(unicast_dsts, vec![0x5011, 0x5012]);
    }

    #[test]
    fn loop12_storm_shaper_preserves_ep2_on_off_unicasts_across_ep1_operations() {
        // 1. cancel_on_off_unicasts (via enqueue_light_on_off) preserves ep-2 in-flight and queued unicasts.
        let mut shaper = StormShaper::new(StormShaperConfig::default());
        shaper.register_group(0x1020, [0x6001, 0x6002]);

        let zcl_ep2_a = build_zcl_on_off(1, OnOffCmd::Off);
        let zcl_ep3_b = build_zcl_on_off(2, OnOffCmd::On);
        shaper.enqueue_unicast(0x6001, 2, 1, CLUSTER_ON_OFF, PROFILE_HA, zcl_ep2_a);
        let tx1 = shaper.tick(10_000);
        assert_eq!(tx1.len(), 1);
        assert!(
            matches!(&tx1[0], ScheduledTx::Unicast(u) if u.dst_addr == 0x6001 && u.dst_ep == 2)
        );
        assert_eq!(shaper.in_flight_count(), 1);

        // Queue a second non-ep1 CLUSTER_ON_OFF unicast on dst_ep=3 for 0x6001 (so it doesn't
        // supersede the in-flight dst_ep=2 transaction on the same endpoint).
        shaper.enqueue_unicast(0x6001, 3, 1, CLUSTER_ON_OFF, PROFILE_HA, zcl_ep3_b);

        // Enqueue ep-1 light ON for 0x6001 -> must NOT cancel ep-2 in-flight or ep-3 queued unicasts.
        assert!(shaper.enqueue_light_on_off(0x6001, true, 15_000));
        assert_eq!(
            shaper.in_flight_count(),
            1,
            "ep-1 enqueue_light_on_off must not cancel in-flight ep-2 CLUSTER_ON_OFF unicast"
        );

        // 2. coalesce_polarity groupcast preserves ep-2 in-flight (0x6001) and queued (0x6001 ep3, 0x6002 ep2) unicasts.
        let zcl_ep2_c = build_zcl_on_off(3, OnOffCmd::Off);
        shaper.enqueue_unicast(0x6002, 2, 1, CLUSTER_ON_OFF, PROFILE_HA, zcl_ep2_c);
        assert!(shaper.enqueue_light_on_off(0x6002, true, 15_000));

        let gc_and_tx = shaper.tick(120_000);
        assert!(gc_and_tx.contains(&ScheduledTx::GroupcastOnOff {
            group_id: 0x1020,
            on: true,
        }));
        assert_eq!(
            shaper.in_flight_count(),
            1 + gc_and_tx
                .iter()
                .filter(|tx| matches!(tx, ScheduledTx::Unicast(_)))
                .count(),
            "coalesce_polarity groupcast must preserve in-flight ep-2 unicast"
        );

        // Drain remaining queued non-ep1 unicasts and verify both (0x6001, ep3) and (0x6002, ep2) were sent.
        let mut non_ep1_dsts = Vec::new();
        for tx in gc_and_tx {
            if let ScheduledTx::Unicast(u) = tx {
                if u.dst_ep != 1 {
                    non_ep1_dsts.push((u.dst_addr, u.dst_ep));
                }
            }
        }
        for step in 1..=5 {
            for tx in shaper.tick(120_000 + step * 50_000) {
                if let ScheduledTx::Unicast(u) = tx {
                    if u.dst_ep != 1 {
                        non_ep1_dsts.push((u.dst_addr, u.dst_ep));
                    }
                }
            }
        }
        non_ep1_dsts.sort_unstable();
        assert_eq!(
            non_ep1_dsts,
            vec![(0x6001, 3), (0x6002, 2)],
            "coalesce_polarity must preserve queued non-ep1 CLUSTER_ON_OFF unicasts"
        );

        // 3. group_safe_two_pointer ignores non-ep1 CLUSTER_ON_OFF unicasts (queued & in-flight) on
        //    non-targeted members that are freshly confirmed in target_on state.
        let mut shaper2 = StormShaper::new(StormShaperConfig::default());
        shaper2.register_group(0x1021, [0x6011, 0x6012, 0x6013]);
        shaper2.confirm_light_state(0x6013, true, 100_000);

        // Put one ep-2 unicast in-flight (with last_tx_us >= updated_at_us) and one ep-3 unicast queued for 0x6013.
        shaper2.enqueue_unicast(
            0x6013,
            2,
            1,
            CLUSTER_ON_OFF,
            PROFILE_HA,
            build_zcl_on_off(4, OnOffCmd::Off),
        );
        let in_flight_ep2 = shaper2.tick(110_000);
        assert_eq!(in_flight_ep2.len(), 1);
        shaper2.enqueue_unicast(
            0x6013,
            3,
            1,
            CLUSTER_ON_OFF,
            PROFILE_HA,
            build_zcl_on_off(5, OnOffCmd::On),
        );

        assert!(shaper2.enqueue_light_on_off(0x6011, true, 120_000));
        assert!(shaper2.enqueue_light_on_off(0x6012, true, 120_000));
        let out = shaper2.tick(220_000);
        assert!(
            out.contains(&ScheduledTx::GroupcastOnOff {
                group_id: 0x1021,
                on: true,
            }),
            "group_safe_two_pointer must not be blocked by ep-2 CLUSTER_ON_OFF unicasts on 0x6013: {out:?}"
        );
    }

    #[test]
    fn loop12_zdo_device_annce_ffd_frees_end_device_children_slot() {
        let mut cfg = ZigbeeHostConfig::new(0x1A62, COORD_IEEE, TEST_NWK_KEY, 15);
        cfg.max_end_device_children = 1;
        let mut host = ZigbeeHost::new(cfg);
        host.permit_join(60, 1_000);

        let dev1_ieee = 0x0015_8D00_CC01_0001u64;
        let dev2_ieee = 0x0015_8D00_CC02_0002u64;

        let build_rfd_assoc_req = |src_ieee: u64| -> Vec<u8> {
            let payload = [MAC_CMD_ASSOCIATION_REQUEST, 0b1000_0000]; // RFD
            let builder = FrameBuilder {
                fcf: FrameControl {
                    frame_type: FrameType::MacCommand,
                    security_enabled: false,
                    frame_pending: false,
                    ack_request: true,
                    pan_id_compression: false,
                    seq_num_suppression: false,
                    ie_present: false,
                    dst_addr_mode: AddrMode::Short,
                    frame_version: FrameVersion::Ieee2003,
                    src_addr_mode: AddrMode::Extended,
                },
                seq_num: Some(1),
                dst_pan_id: Some(0x1A62),
                dst_addr: Addr::Short(COORDINATOR_SHORT_ADDR),
                src_pan_id: Some(0xFFFF),
                src_addr: Addr::Extended(src_ieee),
                aux_security: None,
                header_ies: &[],
                payload: &payload,
            };
            let mut psdu = [0u8; MAX_PSDU_LEN];
            let psdu_len = build_frame(&builder, &mut psdu).unwrap();
            let sp = SpinelFrame {
                header: SpinelHeader::new(Iid::Zigbee, 0),
                cmd: SpinelCmd::PropValueIs,
                prop: Some(SpinelProp::StreamRaw),
                payload: &psdu[..psdu_len],
            };
            let mut raw = vec![0u8; psdu_len + 16];
            let sp_len = encode_spinel_frame(&sp, &mut raw).unwrap();
            raw.truncate(sp_len);
            raw
        };

        // 1. dev1 associates as RFD -> occupies the single end_device_children slot.
        let dev1_short = match host
            .handle_spinel_rx(&build_rfd_assoc_req(dev1_ieee), 2_000)
            .unwrap()
        {
            HostEvent::AssociationResponded {
                assigned_short,
                status: MAC_ASSOC_STATUS_SUCCESS,
                ..
            } => assigned_short,
            other => panic!("expected dev1 assoc success, got {other:?}"),
        };

        // 2. dev2 is rejected while dev1 occupies the slot.
        assert_eq!(
            host.handle_spinel_rx(&build_rfd_assoc_req(dev2_ieee), 2_100)
                .unwrap(),
            HostEvent::AssociationResponded {
                device_ieee: dev2_ieee,
                assigned_short: 0xFFFF,
                status: MAC_ASSOC_STATUS_PAN_AT_CAPACITY,
            }
        );

        // 3. dev1 sends ZDO Device_annce with FFD capability bit (0x02) -> frees end_device_children slot.
        let mut aps_buf = [0u8; 32];
        let hdr_len = ApsHeader::zdo(ApsDeliveryMode::Broadcast, ZDO_DEVICE_ANNCE, 1, false)
            .try_encode_into(&mut aps_buf)
            .unwrap();
        let annce = DeviceAnnce {
            tsn: 1,
            nwk_addr: dev1_short,
            ieee_addr: dev1_ieee,
            capability: 0b0000_0010, // FFD / Router
        }
        .encode();
        aps_buf[hdr_len..hdr_len + annce.len()].copy_from_slice(&annce);
        let annce_rx = wrap_device_spinel_data(
            0x1A62,
            dev1_short,
            dev1_ieee,
            &TEST_NWK_KEY,
            1,
            NwkFrameType::Data,
            &aps_buf[..hdr_len + annce.len()],
        );
        assert!(matches!(
            host.handle_spinel_rx(&annce_rx, 2_200).unwrap(),
            HostEvent::DeviceAnnounced(a) if a.ieee_addr == dev1_ieee && a.is_ffd()
        ));

        // 4. Now dev2 can associate directly!
        assert!(matches!(
            host.handle_spinel_rx(&build_rfd_assoc_req(dev2_ieee), 2_300)
                .unwrap(),
            HostEvent::AssociationResponded {
                device_ieee,
                status: MAC_ASSOC_STATUS_SUCCESS,
                ..
            } if device_ieee == dev2_ieee
        ));
    }

    #[test]
    fn r22_transport_link_key_uses_key_load_key_and_rejects_key_transport_key() {
        use crate::aps_zcl::decrypt_aps_command_payload;

        let current_tclk = [0x42u8; 16];
        let new_tclk = [0x99u8; 16];
        let cmd = TransportLinkKeyCommand {
            link_key: new_tclk,
            dst_ieee: DEVICE_IEEE,
            src_ieee: COORD_IEEE,
        };

        let wire = build_transport_link_key_aps(&cmd, 7, 123, &current_tclk).unwrap();
        let (aps_hdr, hdr_len) = ApsHeader::parse(&wire).unwrap();
        assert!(aps_hdr.security);
        let (aux, _) = NwkAuxSecHeader::parse(&wire[hdr_len..]).unwrap();
        assert_eq!(aux.key_type, ZigbeeKeyType::KeyLoadKey);

        let (_, parsed_fc, parsed_cmd) =
            parse_transport_link_key_aps(&wire, &current_tclk, Some(COORD_IEEE)).unwrap();
        assert_eq!(parsed_fc, 123);
        assert_eq!(parsed_cmd, cmd);

        // decrypt_aps_command_payload must also decrypt KeyLoadKey frames seamlessly.
        let (dec_fc, dec_payload) =
            decrypt_aps_command_payload(&wire, hdr_len, &current_tclk, Some(COORD_IEEE)).unwrap();
        assert_eq!(dec_fc, 123);
        assert_eq!(TransportLinkKeyCommand::parse(&dec_payload).unwrap(), cmd);

        // A Transport-Key frame using KeyTransportKey (0x02) MUST be rejected by parse_transport_link_key_aps.
        let nwk_tk = TransportKeyCommand {
            network_key: TEST_NWK_KEY,
            key_seq_num: 0,
            dst_ieee: DEVICE_IEEE,
            src_ieee: COORD_IEEE,
        };
        let ktk_wire = build_transport_key_aps(&nwk_tk, 8, 124, &current_tclk).unwrap();
        assert_eq!(
            parse_transport_link_key_aps(&ktk_wire, &current_tclk, Some(COORD_IEEE)),
            Err(ApsZclError::Nwk(NwkError::InvalidKeyType(
                ZigbeeKeyType::KeyTransportKey as u8
            )))
        );
    }

    #[test]
    fn r22_verify_key_allows_nwk_only_and_aps_encrypted_modes() {
        let cfg = ZigbeeHostConfig::new(0x1A62, COORD_IEEE, TEST_NWK_KEY, 15);
        let mut host = ZigbeeHost::new(cfg);

        // 1. Device A sends Verify-Key with NWK security only (`aps.security = false`) per Zigbee PRO r22 §4.6.3.7.1 & BDB §10.2.5.
        let dev_a_short = 0x3100u16;
        let dev_a_ieee = 0x0015_8D00_AAAA_0001u64;
        let tclk_a = [0xAAu8; 16];
        host.register_pending_tclk(dev_a_ieee, tclk_a);

        // 1a. Wrong hash over NWK-only Verify-Key -> TclkVerifyFailed, pending key NOT promoted.
        let bad_verify = VerifyKeyCommand {
            key_type: REQUEST_KEY_TYPE_TC_LINK_KEY,
            src_ieee: dev_a_ieee,
            initiator_hash: [0x00u8; 16],
        };
        let mut plain_bad = ApsHeader::command(1, false, false).encode();
        plain_bad.extend_from_slice(&bad_verify.encode());
        let bad_rx = wrap_device_spinel_data(
            0x1A62,
            dev_a_short,
            dev_a_ieee,
            &TEST_NWK_KEY,
            1,
            NwkFrameType::Data,
            &plain_bad,
        );
        assert_eq!(
            host.handle_spinel_rx(&bad_rx, 1_000).unwrap(),
            HostEvent::TclkVerifyFailed {
                device_ieee: dev_a_ieee,
            }
        );
        let bad_frames = host.tick(1_000);
        assert_eq!(bad_frames.len(), 1);
        let bad_mac = parse_frame(decode_spinel_frame(&bad_frames[0]).unwrap().payload).unwrap();
        let bad_nwk = decrypt_nwk_frame(bad_mac.payload, &TEST_NWK_KEY, None).unwrap();
        let (_, bad_aps_len) = ApsHeader::parse(&bad_nwk.payload).unwrap();
        let bad_confirm = ConfirmKeyCommand::parse(&bad_nwk.payload[bad_aps_len..]).unwrap();
        assert_eq!(bad_confirm.status, APS_STATUS_SECURITY_FAIL);
        assert_eq!(host.device_link_key(dev_a_ieee), ZIGBEE_ALLIANCE_09_KEY);

        // 1b. Valid HMAC-AES-MMO(TCLK, 0x03) over NWK-only Verify-Key -> TclkVerified + Confirm-Key(SUCCESS) + promoted.
        let good_verify_a = VerifyKeyCommand::for_tclk(dev_a_ieee, &tclk_a);
        let mut plain_good = ApsHeader::command(2, false, false).encode();
        plain_good.extend_from_slice(&good_verify_a.encode());
        let good_rx_a = wrap_device_spinel_data(
            0x1A62,
            dev_a_short,
            dev_a_ieee,
            &TEST_NWK_KEY,
            2,
            NwkFrameType::Data,
            &plain_good,
        );
        assert_eq!(
            host.handle_spinel_rx(&good_rx_a, 1_100).unwrap(),
            HostEvent::TclkVerified {
                device_ieee: dev_a_ieee,
            }
        );
        let good_frames = host.tick(1_100);
        assert_eq!(good_frames.len(), 1);
        let good_mac = parse_frame(decode_spinel_frame(&good_frames[0]).unwrap().payload).unwrap();
        let good_nwk = decrypt_nwk_frame(good_mac.payload, &TEST_NWK_KEY, None).unwrap();
        let (_, good_aps_len) = ApsHeader::parse(&good_nwk.payload).unwrap();
        let good_confirm = ConfirmKeyCommand::parse(&good_nwk.payload[good_aps_len..]).unwrap();
        assert_eq!(good_confirm.status, APS_STATUS_SUCCESS);
        assert_eq!(host.device_link_key(dev_a_ieee), tclk_a);
        assert!(host.export_incoming_aps_frame_counters().is_empty());

        // 2. Device B sends APS-encrypted Verify-Key (`aps.security = true`) using its pending TCLK ->
        //    still accepted AND records verified_pending_aps_fc (77) for anti-replay.
        let dev_b_short = 0x3200u16;
        let dev_b_ieee = 0x0015_8D00_BBBB_0002u64;
        let tclk_b = [0xBBu8; 16];
        host.register_pending_tclk(dev_b_ieee, tclk_b);
        let good_verify_b = VerifyKeyCommand::for_tclk(dev_b_ieee, &tclk_b);
        let enc_verify_b =
            encrypt_aps_cmd_for_test(3, 77, dev_b_ieee, false, &tclk_b, &good_verify_b.encode());
        let good_rx_b = wrap_device_spinel_data(
            0x1A62,
            dev_b_short,
            dev_b_ieee,
            &TEST_NWK_KEY,
            1,
            NwkFrameType::Data,
            &enc_verify_b,
        );
        assert_eq!(
            host.handle_spinel_rx(&good_rx_b, 1_200).unwrap(),
            HostEvent::TclkVerified {
                device_ieee: dev_b_ieee,
            }
        );
        assert_eq!(host.device_link_key(dev_b_ieee), tclk_b);
        assert_eq!(
            host.export_incoming_aps_frame_counters(),
            vec![(dev_b_ieee, 77)]
        );
    }

    #[test]
    fn r22_update_device_standard_secured_rejoin_updates_topology_without_transport_key() {
        let mut cfg = ZigbeeHostConfig::new(0x1A62, COORD_IEEE, TEST_NWK_KEY, 15);
        cfg.max_end_device_children = 1;
        let mut host = ZigbeeHost::new(cfg);
        host.permit_join(60, 1_000);

        let child_ieee = 0x0015_8D00_CCCC_0001u64;
        let other_rfd_ieee = 0x0015_8D00_CCCC_0002u64;
        let router_short = 0x4444u16;

        // 1. Direct RFD child associates with coordinator (occupies the only end_device_children slot).
        let build_rfd_assoc_req = |src_ieee: u64| -> Vec<u8> {
            let payload = [MAC_CMD_ASSOCIATION_REQUEST, 0b1000_0000]; // RFD
            let builder = FrameBuilder {
                fcf: FrameControl {
                    frame_type: FrameType::MacCommand,
                    security_enabled: false,
                    frame_pending: false,
                    ack_request: true,
                    pan_id_compression: false,
                    seq_num_suppression: false,
                    ie_present: false,
                    dst_addr_mode: AddrMode::Short,
                    frame_version: FrameVersion::Ieee2003,
                    src_addr_mode: AddrMode::Extended,
                },
                seq_num: Some(1),
                dst_pan_id: Some(0x1A62),
                dst_addr: Addr::Short(COORDINATOR_SHORT_ADDR),
                src_pan_id: Some(0xFFFF),
                src_addr: Addr::Extended(src_ieee),
                aux_security: None,
                header_ies: &[],
                payload: &payload,
            };
            let mut psdu = [0u8; MAX_PSDU_LEN];
            let psdu_len = build_frame(&builder, &mut psdu).unwrap();
            let sp = SpinelFrame {
                header: SpinelHeader::new(Iid::Zigbee, 0),
                cmd: SpinelCmd::PropValueIs,
                prop: Some(SpinelProp::StreamRaw),
                payload: &psdu[..psdu_len],
            };
            let mut raw = vec![0u8; psdu_len + 16];
            let sp_len = encode_spinel_frame(&sp, &mut raw).unwrap();
            raw.truncate(sp_len);
            raw
        };
        let old_child_short = match host
            .handle_spinel_rx(&build_rfd_assoc_req(child_ieee), 1_500)
            .unwrap()
        {
            HostEvent::AssociationResponded {
                assigned_short,
                status: MAC_ASSOC_STATUS_SUCCESS,
                ..
            } => assigned_short,
            other => panic!("expected assoc success, got {other:?}"),
        };
        let _ = host.tick(1_500);

        // Queue an indirect TX frame + source route for the child before it roams.
        host.enqueue_indirect_tx_at(child_ieee, vec![0xAA, 0xBB], 1_600);
        let _ = host.tick(1_600);
        let rr_payload = [NWK_CMD_ROUTE_RECORD, 1, 0x44, 0x44];
        let rr_rx = wrap_device_spinel_data(
            0x1A62,
            old_child_short,
            child_ieee,
            &TEST_NWK_KEY,
            1,
            NwkFrameType::Command,
            &rr_payload,
        );
        host.handle_spinel_rx(&rr_rx, 1_700).unwrap();
        assert!(host.source_routes().get(old_child_short).is_some());

        // Close permit-join to confirm StandardSecuredRejoin still updates topology with permit-join closed.
        host.permit_join(0, 1_800);
        let aps_fc_before = host.aps_frame_counter();

        // 2. Router reports StandardSecuredRejoin (0x00) for child_ieee -> updates topology, NO Transport-Key!
        let new_child_short = 0x5555u16;
        let upd = UpdateDeviceCommand {
            device_ieee: child_ieee,
            device_short: new_child_short,
            status: UpdateDeviceStatus::StandardSecuredRejoin,
        };
        assert_eq!(
            host.handle_update_device(router_short, upd, 2_000).unwrap(),
            HostEvent::UpdateDevice(upd)
        );
        // Outgoing APS frame counter must NOT advance (no Transport-Key generated).
        assert_eq!(host.aps_frame_counter(), aps_fc_before);

        // Any emitted Spinel frames must only be src-match remove control frames — zero raw MAC frames.
        let emitted = host.tick(2_000);
        let mut saw_src_match_remove = false;
        for frame in &emitted {
            let decoded = decode_spinel_frame(frame).unwrap();
            assert_ne!(
                decoded.prop,
                Some(SpinelProp::StreamRaw),
                "StandardSecuredRejoin MUST NOT emit a Transport-Key MAC frame"
            );
            if decoded.cmd == SpinelCmd::PropValueRemove {
                saw_src_match_remove = true;
            }
        }
        assert!(
            saw_src_match_remove,
            "expected src-match remove frames for cleared indirect_tx_queue"
        );

        // Topology/parent state updated: short_to_ieee rebound, stale route evicted, end_device_children freed.
        assert_eq!(host.short_to_ieee(new_child_short), Some(child_ieee));
        assert!(host.source_routes().get(old_child_short).is_none());
        assert!(host.source_routes().get(new_child_short).is_none());
        host.permit_join(60, 2_100);
        assert!(matches!(
            host.handle_spinel_rx(&build_rfd_assoc_req(other_rfd_ieee), 2_200)
                .unwrap(),
            HostEvent::AssociationResponded {
                device_ieee,
                status: MAC_ASSOC_STATUS_SUCCESS,
                ..
            } if device_ieee == other_rfd_ieee
        ));
        let _ = host.tick(2_200);

        // 3. Contrast: TrustCenterRejoin (0x03) MUST still queue a Transport-Key frame.
        let tc_rejoin_upd = UpdateDeviceCommand {
            device_ieee: child_ieee,
            device_short: new_child_short,
            status: UpdateDeviceStatus::TrustCenterRejoin,
        };
        assert_eq!(
            host.handle_update_device(router_short, tc_rejoin_upd, 2_300)
                .unwrap(),
            HostEvent::UpdateDevice(tc_rejoin_upd)
        );
        assert_eq!(host.aps_frame_counter(), aps_fc_before + 1);
        let tc_emitted = host.tick(2_300);
        assert!(tc_emitted
            .iter()
            .any(|f| decode_spinel_frame(f).unwrap().prop == Some(SpinelProp::StreamRaw)));
    }

    #[test]
    fn e2e_handle_spinel_rx_tclk_handshake_default_and_install_code() {
        let install_code: [u8; 18] = [
            0x83, 0xFE, 0xD3, 0x40, 0x7A, 0x93, 0x97, 0x23, 0xA5, 0xC6, 0x39, 0xB2, 0x69, 0x16,
            0xD5, 0x05, 0xC3, 0xB5,
        ];

        for use_install_code in [false, true] {
            let cfg = ZigbeeHostConfig::new(0x1A62, COORD_IEEE, TEST_NWK_KEY, 15);
            let mut host = ZigbeeHost::new(cfg);

            let dev_short = 0x3456u16;
            let dev_ieee = if use_install_code {
                0x0015_8D00_AAAA_0002u64
            } else {
                0x0015_8D00_AAAA_0001u64
            };
            let initial_key = if use_install_code {
                host.register_install_code(dev_ieee, &install_code).unwrap()
            } else {
                ZIGBEE_ALLIANCE_09_KEY
            };
            let new_tclk = if use_install_code {
                [0xB2u8; 16]
            } else {
                [0xA1u8; 16]
            };
            host.register_pending_tclk(dev_ieee, new_tclk);

            // 1. Device sends APS-encrypted Request-Key(TCLK) via handle_spinel_rx.
            let req_cmd = RequestKeyCommand::trust_center_link_key();
            let req_aps =
                encrypt_aps_cmd_for_test(1, 1, dev_ieee, true, &initial_key, &req_cmd.encode());
            let req_rx = wrap_device_spinel_data(
                0x1A62,
                dev_short,
                dev_ieee,
                &TEST_NWK_KEY,
                1,
                NwkFrameType::Data,
                &req_aps,
            );
            assert_eq!(
                host.handle_spinel_rx(&req_rx, 1_000).unwrap(),
                HostEvent::TclkRequested {
                    src_addr: dev_short,
                    device_ieee: dev_ieee,
                }
            );

            // 2. Host emits Transport-Key(TCLK) protected with KeyLoadKey derived from initial_key.
            let tx1 = host.tick(1_000);
            assert_eq!(tx1.len(), 1);
            let tk_mac = parse_frame(decode_spinel_frame(&tx1[0]).unwrap().payload).unwrap();
            let tk_nwk = decrypt_nwk_frame(tk_mac.payload, &TEST_NWK_KEY, None).unwrap();
            let (_, aps_hdr_len) = ApsHeader::parse(&tk_nwk.payload).unwrap();
            let (tk_aux, _) = NwkAuxSecHeader::parse(&tk_nwk.payload[aps_hdr_len..]).unwrap();
            assert_eq!(tk_aux.key_type, ZigbeeKeyType::KeyLoadKey);
            let (_, _, parsed_tk) =
                parse_transport_link_key_aps(&tk_nwk.payload, &initial_key, None).unwrap();
            assert_eq!(parsed_tk.link_key, new_tclk);
            assert_eq!(parsed_tk.dst_ieee, dev_ieee);
            assert_eq!(parsed_tk.src_ieee, COORD_IEEE);
            // Pending TCLK must NOT be promoted yet.
            assert_eq!(host.device_link_key(dev_ieee), initial_key);

            // 3. Device sends NWK-only Verify-Key (aps.security = false) via handle_spinel_rx.
            let verify_cmd = VerifyKeyCommand::for_tclk(dev_ieee, &new_tclk);
            let mut verify_aps = ApsHeader::command(2, false, false).encode();
            verify_aps.extend_from_slice(&verify_cmd.encode());
            let verify_rx = wrap_device_spinel_data(
                0x1A62,
                dev_short,
                dev_ieee,
                &TEST_NWK_KEY,
                2,
                NwkFrameType::Data,
                &verify_aps,
            );
            assert_eq!(
                host.handle_spinel_rx(&verify_rx, 2_000).unwrap(),
                HostEvent::TclkVerified {
                    device_ieee: dev_ieee,
                }
            );

            // 4. Host emits Confirm-Key(SUCCESS) and promotes new_tclk to active device_link_keys.
            let tx2 = host.tick(2_000);
            assert_eq!(tx2.len(), 1);
            let ck_mac = parse_frame(decode_spinel_frame(&tx2[0]).unwrap().payload).unwrap();
            let ck_nwk = decrypt_nwk_frame(ck_mac.payload, &TEST_NWK_KEY, None).unwrap();
            let (ck_aps, ck_aps_len) = ApsHeader::parse(&ck_nwk.payload).unwrap();
            assert_eq!(ck_aps.frame_type, ApsFrameType::Command);
            assert!(!ck_aps.security);
            let confirm = ConfirmKeyCommand::parse(&ck_nwk.payload[ck_aps_len..]).unwrap();
            assert_eq!(confirm.status, APS_STATUS_SUCCESS);
            assert_eq!(confirm.key_type, REQUEST_KEY_TYPE_TC_LINK_KEY);
            assert_eq!(confirm.dst_ieee, dev_ieee);
            assert_eq!(host.device_link_key(dev_ieee), new_tclk);
        }
    }

    #[test]
    fn parse_transport_key_aps_rejects_key_load_key_and_data_key() {
        let link_cmd = TransportLinkKeyCommand {
            link_key: [0x5Au8; 16],
            dst_ieee: DEVICE_IEEE,
            src_ieee: COORD_IEEE,
        };
        let klk_aps =
            build_transport_link_key_aps(&link_cmd, 1, 10, &ZIGBEE_ALLIANCE_09_KEY).unwrap();
        assert_eq!(
            parse_transport_key_aps(&klk_aps, &ZIGBEE_ALLIANCE_09_KEY, None),
            Err(ApsZclError::Nwk(NwkError::InvalidKeyType(
                ZigbeeKeyType::KeyLoadKey as u8
            )))
        );

        let nwk_cmd = TransportKeyCommand {
            network_key: TEST_NWK_KEY,
            key_seq_num: 0,
            dst_ieee: DEVICE_IEEE,
            src_ieee: COORD_IEEE,
        };
        let dk_aps = encrypt_aps_cmd_for_test(
            2,
            11,
            COORD_IEEE,
            true,
            &ZIGBEE_ALLIANCE_09_KEY,
            &nwk_cmd.encode(),
        );
        assert_eq!(
            parse_transport_key_aps(&dk_aps, &ZIGBEE_ALLIANCE_09_KEY, None),
            Err(ApsZclError::Nwk(NwkError::InvalidKeyType(
                ZigbeeKeyType::DataKey as u8
            )))
        );
    }

    #[test]
    fn multihop_nwk_only_verify_key_spoof_rejected_and_replay_rejected() {
        let cfg = ZigbeeHostConfig::new(0x1A62, COORD_IEEE, TEST_NWK_KEY, 15);
        let mut host = ZigbeeHost::new(cfg);

        let router_short = 0x2200u16;
        let router_ieee = 0x0015_8D00_2200_0001u64;
        let end_short = 0x4400u16;
        let end_ieee = 0x0015_8D00_4400_0001u64;
        let victim_ieee = 0x0015_8D00_9900_0001u64;

        let end_pending_tclk = [0x33u8; 16];
        let victim_pending_tclk = [0x44u8; 16];
        host.register_pending_tclk(end_ieee, end_pending_tclk);
        host.register_pending_tclk(victim_ieee, victim_pending_tclk);

        let build_multihop_rx = |nwk_fc: u32, aps_bytes: &[u8]| -> Vec<u8> {
            let mut nwk_fcf = NwkFrameControl::data_secured();
            nwk_fcf.src_ieee = true;
            let nwk_hdr = NwkHeader {
                frame_ctrl: nwk_fcf,
                dst_addr: COORDINATOR_SHORT_ADDR,
                src_addr: end_short,
                radius: 10,
                seq_num: 12,
                dst_ieee: None,
                src_ieee: Some(end_ieee),
                multicast_ctrl: None,
                source_route: None,
            };
            let nwk_aux = NwkAuxSecHeader::network_key(nwk_fc, router_ieee, 0);
            let enc_nwk = encrypt_nwk_frame(&nwk_hdr, &nwk_aux, aps_bytes, &TEST_NWK_KEY).unwrap();
            let mac_builder = FrameBuilder {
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
                seq_num: Some(1),
                dst_pan_id: Some(0x1A62),
                dst_addr: Addr::Short(COORDINATOR_SHORT_ADDR),
                src_pan_id: None,
                src_addr: Addr::Short(router_short),
                aux_security: None,
                header_ies: &[],
                payload: &enc_nwk,
            };
            let mut psdu = [0u8; MAX_PSDU_LEN];
            let psdu_len = build_frame(&mac_builder, &mut psdu).unwrap();
            let sp = SpinelFrame {
                header: SpinelHeader::new(Iid::Zigbee, 0),
                cmd: SpinelCmd::PropValueIs,
                prop: Some(SpinelProp::StreamRaw),
                payload: &psdu[..psdu_len],
            };
            let mut raw = vec![0u8; psdu_len + 16];
            let sp_len = encode_spinel_frame(&sp, &mut raw).unwrap();
            raw.truncate(sp_len);
            raw
        };

        // 1. Spoofed NWK-only Verify-Key where verify.src_ieee (victim) != aps_originator_ieee (end).
        let spoof_verify = VerifyKeyCommand::for_tclk(victim_ieee, &victim_pending_tclk);
        let mut spoof_aps = ApsHeader::command(1, false, false).encode();
        spoof_aps.extend_from_slice(&spoof_verify.encode());
        let spoof_rx = build_multihop_rx(10, &spoof_aps);
        assert_eq!(
            host.handle_spinel_rx(&spoof_rx, 1_000).unwrap(),
            HostEvent::TclkVerifyFailed {
                device_ieee: victim_ieee,
            }
        );
        let spoof_tx = host.tick(1_000);
        assert_eq!(spoof_tx.len(), 1);
        let ck_mac = parse_frame(decode_spinel_frame(&spoof_tx[0]).unwrap().payload).unwrap();
        let ck_nwk = decrypt_nwk_frame(ck_mac.payload, &TEST_NWK_KEY, None).unwrap();
        let (_, ck_aps_len) = ApsHeader::parse(&ck_nwk.payload).unwrap();
        let confirm = ConfirmKeyCommand::parse(&ck_nwk.payload[ck_aps_len..]).unwrap();
        assert_eq!(confirm.status, APS_STATUS_SECURITY_FAIL);
        assert_eq!(confirm.dst_ieee, victim_ieee);
        assert_eq!(host.device_link_key(victim_ieee), ZIGBEE_ALLIANCE_09_KEY);

        // 2. Legitimate multi-hop NWK-only Verify-Key from end_ieee succeeds.
        let valid_verify = VerifyKeyCommand::for_tclk(end_ieee, &end_pending_tclk);
        let mut valid_aps = ApsHeader::command(2, false, false).encode();
        valid_aps.extend_from_slice(&valid_verify.encode());
        let valid_rx = build_multihop_rx(11, &valid_aps);
        assert_eq!(
            host.handle_spinel_rx(&valid_rx, 2_000).unwrap(),
            HostEvent::TclkVerified {
                device_ieee: end_ieee,
            }
        );
        assert_eq!(host.device_link_key(end_ieee), end_pending_tclk);
        let _ = host.tick(2_000);

        // 3. Replaying the exact same NWK-only Verify-Key frame is rejected with ReplayDetected.
        assert_eq!(
            host.handle_spinel_rx(&valid_rx, 3_000),
            Err(HostError::Nwk(NwkError::ReplayDetected))
        );
        assert!(host.tick(3_000).is_empty());
    }

    #[test]
    fn update_device_standard_secured_rejoin_via_handle_spinel_rx() {
        use ieee802154_core::aes_ccm::{ccm_star_encrypt, SecurityLevel};

        let cfg = ZigbeeHostConfig::new(0x1A62, COORD_IEEE, TEST_NWK_KEY, 15);
        let mut host = ZigbeeHost::new(cfg);

        let router_short = 0x2345u16;
        let router_ieee = 0x0015_8D00_2345_0001u64;
        let child_short = 0x6789u16;
        let child_ieee = 0x0015_8D00_6789_0001u64;

        let router_ic: [u8; 18] = [
            0x83, 0xFE, 0xD3, 0x40, 0x7A, 0x93, 0x97, 0x23, 0xA5, 0xC6, 0x39, 0xB2, 0x69, 0x16,
            0xD5, 0x05, 0xC3, 0xB5,
        ];
        let router_key = host.register_install_code(router_ieee, &router_ic).unwrap();
        let child_ic: [u8; 10] = [0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x00, 0x00];
        let mut child_ic_valid = child_ic;
        let crc = zigbee_install_code_crc16(&child_ic[..8]).to_le_bytes();
        child_ic_valid[8..10].copy_from_slice(&crc);
        host.register_install_code(child_ieee, &child_ic_valid)
            .unwrap();

        let upd = UpdateDeviceCommand {
            device_ieee: child_ieee,
            device_short: child_short,
            status: UpdateDeviceStatus::StandardSecuredRejoin,
        };

        // 1. Unencrypted Update-Device(StandardSecuredRejoin) for a unique-TCLK device is rejected.
        let mut plain_aps = ApsHeader::command(1, false, true).encode();
        plain_aps.extend_from_slice(&upd.encode());
        let plain_rx = wrap_device_spinel_data(
            0x1A62,
            router_short,
            router_ieee,
            &TEST_NWK_KEY,
            1,
            NwkFrameType::Data,
            &plain_aps,
        );
        assert_eq!(
            host.handle_spinel_rx(&plain_rx, 1_000),
            Err(HostError::ApsZcl(ApsZclError::SecurityNotEnabled))
        );
        assert!(host.tick(1_000).is_empty());

        // 2. APS-authenticated Update-Device(StandardSecuredRejoin) with ack_request = true
        //    emits ONLY an APS ACK and 0 Transport-Key frames.
        let aps_hdr = ApsHeader::command(2, true, true).encode();
        let aux = NwkAuxSecHeader {
            key_type: ZigbeeKeyType::DataKey,
            extended_nonce: true,
            sec_ctrl_upper: 0,
            frame_counter: 5,
            source_ieee: Some(router_ieee),
            key_seq_num: None,
        };
        let mut aad = Vec::with_capacity(aps_hdr.len() + aux.encoded_len());
        aad.extend_from_slice(&aps_hdr);
        aad.extend_from_slice(&aux.encode_crypto());
        let mut ct = upd.encode().to_vec();
        let nonce = build_zigbee_nonce(router_ieee, 5, aux.sec_ctrl_crypto());
        let mut mic = [0u8; 4];
        ccm_star_encrypt(
            &router_key,
            &nonce,
            &aad,
            &mut ct,
            SecurityLevel::EncMic32,
            &mut mic,
        )
        .unwrap();
        let mut enc_aps = aps_hdr;
        enc_aps.extend_from_slice(&aux.encode_wire());
        enc_aps.extend_from_slice(&ct);
        enc_aps.extend_from_slice(&mic);

        let aps_fc_before = host.aps_frame_counter();
        let auth_rx = wrap_device_spinel_data(
            0x1A62,
            router_short,
            router_ieee,
            &TEST_NWK_KEY,
            2,
            NwkFrameType::Data,
            &enc_aps,
        );
        assert_eq!(
            host.handle_spinel_rx(&auth_rx, 2_000).unwrap(),
            HostEvent::UpdateDevice(upd)
        );
        assert_eq!(host.aps_frame_counter(), aps_fc_before);
        assert_eq!(host.short_to_ieee(child_short), Some(child_ieee));

        let emitted = host.tick(2_000);
        assert_eq!(emitted.len(), 1, "expected only APS ACK, no Transport-Key");
        let ack_mac = parse_frame(decode_spinel_frame(&emitted[0]).unwrap().payload).unwrap();
        let ack_nwk = decrypt_nwk_frame(ack_mac.payload, &TEST_NWK_KEY, None).unwrap();
        let ack_aps = parse_aps_ack(&ack_nwk.payload).unwrap();
        assert_eq!(ack_aps.frame_type, ApsFrameType::Ack);
        assert_eq!(ack_aps.aps_counter, 2);
    }

    #[test]
    fn multihop_compact_nonce_nwk_and_aps_encrypted_data_decrypt_replay_tamper() {
        use ieee802154_core::aes_ccm::{ccm_star_encrypt, SecurityLevel};

        let cfg = ZigbeeHostConfig::new(0x1A62, COORD_IEEE, TEST_NWK_KEY, 15);
        let mut host = ZigbeeHost::new(cfg);

        let router_short = 0x2001u16;
        let router_ieee = 0x0015_8D00_2001_0001u64;
        let end_short = 0x4001u16;
        let end_ieee = 0x0015_8D00_4001_0001u64;

        // Register router_short -> router_ieee via an initial extended-nonce frame so the host
        // knows router_ieee for compact-nonce NWK fallback.
        let annce = DeviceAnnce {
            tsn: 1,
            nwk_addr: router_short,
            ieee_addr: router_ieee,
            capability: 0b0000_1110,
        };
        let mut annce_aps =
            ApsHeader::zdo(ApsDeliveryMode::Broadcast, ZDO_DEVICE_ANNCE, 1, false).encode();
        annce_aps.extend_from_slice(&annce.encode());
        let annce_rx = wrap_device_spinel_data(
            0x1A62,
            router_short,
            router_ieee,
            &TEST_NWK_KEY,
            1,
            NwkFrameType::Data,
            &annce_aps,
        );
        host.handle_spinel_rx(&annce_rx, 1_000).unwrap();
        let _ = host.tick(1_000);

        // Provision a unique active link key for end_ieee via install code.
        let end_ic: [u8; 18] = [
            0x83, 0xFE, 0xD3, 0x40, 0x7A, 0x93, 0x97, 0x23, 0xA5, 0xC6, 0x39, 0xB2, 0x69, 0x16,
            0xD5, 0x05, 0xC3, 0xB5,
        ];
        let end_key = host.register_install_code(end_ieee, &end_ic).unwrap();

        let build_aps_enc_data = |aps_counter: u8, aps_fc: u32, tamper: bool| -> Vec<u8> {
            let mut aps_hdr = ApsHeader::unicast_ha(1, 1, CLUSTER_ON_OFF, aps_counter, true);
            aps_hdr.security = true;
            let aps_hdr_bytes = aps_hdr.encode();
            let aps_aux = NwkAuxSecHeader {
                key_type: ZigbeeKeyType::DataKey,
                extended_nonce: true,
                sec_ctrl_upper: 0,
                frame_counter: aps_fc,
                source_ieee: Some(end_ieee),
                key_seq_num: None,
            };
            let mut aad = Vec::with_capacity(aps_hdr_bytes.len() + aps_aux.encoded_len());
            aad.extend_from_slice(&aps_hdr_bytes);
            aad.extend_from_slice(&aps_aux.encode_crypto());
            let mut ct = build_zcl_report_attributes(
                7,
                &[AttributeReport {
                    attr_id: ZCL_ATTR_ON_OFF,
                    value: ZclValue::Bool(true),
                }],
            );
            let nonce = build_zigbee_nonce(end_ieee, aps_fc, aps_aux.sec_ctrl_crypto());
            let mut mic = [0u8; 4];
            ccm_star_encrypt(
                &end_key,
                &nonce,
                &aad,
                &mut ct,
                SecurityLevel::EncMic32,
                &mut mic,
            )
            .unwrap();
            if tamper {
                ct[0] ^= 0xFF;
            }
            let mut out = aps_hdr_bytes;
            out.extend_from_slice(&aps_aux.encode_wire());
            out.extend_from_slice(&ct);
            out.extend_from_slice(&mic);
            out
        };

        let wrap_multihop_compact_nwk = |nwk_fc: u32, aps_bytes: &[u8]| -> Vec<u8> {
            let mut nwk_fcf = NwkFrameControl::data_secured();
            nwk_fcf.src_ieee = true;
            let nwk_hdr = NwkHeader {
                frame_ctrl: nwk_fcf,
                dst_addr: COORDINATOR_SHORT_ADDR,
                src_addr: end_short,
                radius: 10,
                seq_num: 20,
                dst_ieee: None,
                src_ieee: Some(end_ieee),
                multicast_ctrl: None,
                source_route: None,
            };
            // Compact nonce (`extended_nonce = false`): omits router_ieee on the wire,
            // so decryption MUST use MAC-source fallback (router_ieee), NOT nwk_hdr.src_ieee (end_ieee)!
            let nwk_aux = NwkAuxSecHeader::network_key_compact(nwk_fc, router_ieee, 0);
            let enc_nwk = encrypt_nwk_frame(&nwk_hdr, &nwk_aux, aps_bytes, &TEST_NWK_KEY).unwrap();
            let mac_builder = FrameBuilder {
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
                seq_num: Some(2),
                dst_pan_id: Some(0x1A62),
                dst_addr: Addr::Short(COORDINATOR_SHORT_ADDR),
                src_pan_id: None,
                src_addr: Addr::Short(router_short),
                aux_security: None,
                header_ies: &[],
                payload: &enc_nwk,
            };
            let mut psdu = [0u8; MAX_PSDU_LEN];
            let psdu_len = build_frame(&mac_builder, &mut psdu).unwrap();
            let sp = SpinelFrame {
                header: SpinelHeader::new(Iid::Zigbee, 0),
                cmd: SpinelCmd::PropValueIs,
                prop: Some(SpinelProp::StreamRaw),
                payload: &psdu[..psdu_len],
            };
            let mut raw = vec![0u8; psdu_len + 16];
            let sp_len = encode_spinel_frame(&sp, &mut raw).unwrap();
            raw.truncate(sp_len);
            raw
        };

        // 1. Valid multi-hop compact-nonce NWK + APS-encrypted Data frame decrypts and emits APS ACK.
        let valid_aps = build_aps_enc_data(10, 100, false);
        let valid_rx = wrap_multihop_compact_nwk(2, &valid_aps);
        assert_eq!(
            host.handle_spinel_rx(&valid_rx, 2_000).unwrap(),
            HostEvent::AttributeReports {
                src_addr: end_short,
                src_ep: 1,
                cluster_id: CLUSTER_ON_OFF,
                reports: vec![AttributeReport {
                    attr_id: ZCL_ATTR_ON_OFF,
                    value: ZclValue::Bool(true),
                }],
            }
        );
        let ack_frames = host.tick(2_000);
        assert_eq!(ack_frames.len(), 1);
        let ack_mac = parse_frame(decode_spinel_frame(&ack_frames[0]).unwrap().payload).unwrap();
        let ack_nwk = decrypt_nwk_frame(ack_mac.payload, &TEST_NWK_KEY, None).unwrap();
        let ack_aps = parse_aps_ack(&ack_nwk.payload).unwrap();
        assert_eq!(ack_aps.aps_counter, 10);

        // 2. APS replay (fresh NWK frame counter, replayed aps_fc = 100) rejected with NO APS ACK.
        let replay_rx = wrap_multihop_compact_nwk(3, &valid_aps);
        assert_eq!(
            host.handle_spinel_rx(&replay_rx, 3_000),
            Err(HostError::ApsZcl(ApsZclError::ReplayDetected))
        );
        assert!(host.tick(3_000).is_empty());

        // 3. APS tamper (fresh NWK + APS frame counters, flipped ciphertext) rejected with NO APS ACK.
        let tamper_aps = build_aps_enc_data(11, 101, true);
        let tamper_rx = wrap_multihop_compact_nwk(4, &tamper_aps);
        assert_eq!(
            host.handle_spinel_rx(&tamper_rx, 4_000),
            Err(HostError::ApsZcl(ApsZclError::Crypto(CcmError::AuthFailed)))
        );
        assert!(host.tick(4_000).is_empty());
    }

    #[test]
    fn unhandled_aps_encrypted_command_falls_through_with_decrypted_plaintext() {
        use ieee802154_core::aes_ccm::{ccm_star_encrypt, SecurityLevel};

        let cfg = ZigbeeHostConfig::new(0x1A62, COORD_IEEE, TEST_NWK_KEY, 15);
        let mut host = ZigbeeHost::new(cfg);

        let dev_short = 0x3344u16;
        let dev_ic: [u8; 18] = [
            0x83, 0xFE, 0xD3, 0x40, 0x7A, 0x93, 0x97, 0x23, 0xA5, 0xC6, 0x39, 0xB2, 0x69, 0x16,
            0xD5, 0x05, 0xC3, 0xB5,
        ];
        let dev_key = host.register_install_code(DEVICE_IEEE, &dev_ic).unwrap();

        // Unhandled APS Command: Switch-Key (cmd_id = 0x09, key_seq_num = 0x02).
        let plaintext = [0x09u8, 0x02];
        let aps_hdr = ApsHeader::command(5, true, true);
        let aps_hdr_bytes = aps_hdr.encode();
        let aps_aux = NwkAuxSecHeader {
            key_type: ZigbeeKeyType::DataKey,
            extended_nonce: true,
            sec_ctrl_upper: 0,
            frame_counter: 10,
            source_ieee: Some(DEVICE_IEEE),
            key_seq_num: None,
        };
        let mut aad = Vec::with_capacity(aps_hdr_bytes.len() + aps_aux.encoded_len());
        aad.extend_from_slice(&aps_hdr_bytes);
        aad.extend_from_slice(&aps_aux.encode_crypto());
        let mut ct = plaintext.to_vec();
        let nonce = build_zigbee_nonce(DEVICE_IEEE, 10, aps_aux.sec_ctrl_crypto());
        let mut mic = [0u8; 4];
        ccm_star_encrypt(
            &dev_key,
            &nonce,
            &aad,
            &mut ct,
            SecurityLevel::EncMic32,
            &mut mic,
        )
        .unwrap();

        let mut aps_bytes = aps_hdr_bytes;
        aps_bytes.extend_from_slice(&aps_aux.encode_wire());
        aps_bytes.extend_from_slice(&ct);
        aps_bytes.extend_from_slice(&mic);

        let rx = wrap_device_spinel_data(
            0x1A62,
            dev_short,
            DEVICE_IEEE,
            &TEST_NWK_KEY,
            1,
            NwkFrameType::Data,
            &aps_bytes,
        );
        let event = host.handle_spinel_rx(&rx, 1_000).unwrap();
        assert_eq!(
            event,
            HostEvent::ZclFrame {
                src_addr: dev_short,
                src_ep: 0,
                cluster_id: 0,
                payload: plaintext.to_vec(),
            }
        );
    }

    #[test]
    fn aps_encrypted_data_rejects_non_data_key_type() {
        use ieee802154_core::aes_ccm::{ccm_star_encrypt, SecurityLevel};

        let cfg = ZigbeeHostConfig::new(0x1A62, COORD_IEEE, TEST_NWK_KEY, 15);
        let mut host = ZigbeeHost::new(cfg);

        let dev_short = 0x3355u16;
        let dev_ic: [u8; 18] = [
            0x83, 0xFE, 0xD3, 0x40, 0x7A, 0x93, 0x97, 0x23, 0xA5, 0xC6, 0x39, 0xB2, 0x69, 0x16,
            0xD5, 0x05, 0xC3, 0xB5,
        ];
        let dev_key = host.register_install_code(DEVICE_IEEE, &dev_ic).unwrap();

        let cases = [
            (
                ZigbeeKeyType::KeyLoadKey,
                derive_key_load_key(&dev_key),
                1u32,
                10u8,
            ),
            (
                ZigbeeKeyType::KeyTransportKey,
                *zigbee_alliance_09_key_transport_key(),
                2u32,
                11u8,
            ),
        ];

        for (key_type, enc_key, nwk_fc, aps_counter) in cases {
            let mut aps_hdr = ApsHeader::unicast_ha(1, 1, CLUSTER_ON_OFF, aps_counter, true);
            aps_hdr.security = true;
            let aps_hdr_bytes = aps_hdr.encode();
            let aps_aux = NwkAuxSecHeader {
                key_type,
                extended_nonce: true,
                sec_ctrl_upper: 0,
                frame_counter: 20 + nwk_fc,
                source_ieee: Some(DEVICE_IEEE),
                key_seq_num: None,
            };
            let mut aad = Vec::with_capacity(aps_hdr_bytes.len() + aps_aux.encoded_len());
            aad.extend_from_slice(&aps_hdr_bytes);
            aad.extend_from_slice(&aps_aux.encode_crypto());
            let mut ct = build_zcl_report_attributes(
                7,
                &[AttributeReport {
                    attr_id: ZCL_ATTR_ON_OFF,
                    value: ZclValue::Bool(true),
                }],
            );
            let nonce = build_zigbee_nonce(DEVICE_IEEE, 20 + nwk_fc, aps_aux.sec_ctrl_crypto());
            let mut mic = [0u8; 4];
            ccm_star_encrypt(
                &enc_key,
                &nonce,
                &aad,
                &mut ct,
                SecurityLevel::EncMic32,
                &mut mic,
            )
            .unwrap();

            let mut aps_bytes = aps_hdr_bytes;
            aps_bytes.extend_from_slice(&aps_aux.encode_wire());
            aps_bytes.extend_from_slice(&ct);
            aps_bytes.extend_from_slice(&mic);

            let rx = wrap_device_spinel_data(
                0x1A62,
                dev_short,
                DEVICE_IEEE,
                &TEST_NWK_KEY,
                nwk_fc,
                NwkFrameType::Data,
                &aps_bytes,
            );
            assert_eq!(
                host.handle_spinel_rx(&rx, u64::from(nwk_fc) * 1_000),
                Err(HostError::ApsZcl(ApsZclError::Nwk(
                    NwkError::InvalidKeyType(key_type as u8)
                )))
            );
            assert!(host.tick(u64::from(nwk_fc) * 1_000).is_empty());
        }
    }

    #[test]
    fn link_status_uses_radius_one_and_ungrouped_light_bypasses_coalesce_wait() {
        // 1. Link Status (0x08) MUST use NWK radius == 1 while MTORR keeps default radius == 30.
        let cfg = ZigbeeHostConfig::new(0x1A62, COORD_IEEE, TEST_NWK_KEY, 15);
        let mut host = ZigbeeHost::new(cfg);
        assert!(host.enqueue_link_status());
        assert!(host.enqueue_mtorr(true));

        let frames0 = host.tick(0);
        assert_eq!(frames0.len(), 1);
        let frames1 = host.tick(500_000);
        assert_eq!(frames1.len(), 1);

        let sp_ls = decode_spinel_frame(&frames0[0]).unwrap();
        let mac_ls = parse_frame(sp_ls.payload).unwrap();
        let dec_ls = decrypt_nwk_frame(mac_ls.payload, &TEST_NWK_KEY, Some(COORD_IEEE)).unwrap();
        assert_eq!(dec_ls.payload[0], NWK_CMD_LINK_STATUS);
        assert_eq!(
            dec_ls.header.radius, 1,
            "Zigbee PRO Link Status (0x08) must use radius=1"
        );

        let sp_mtorr = decode_spinel_frame(&frames1[0]).unwrap();
        let mac_mtorr = parse_frame(sp_mtorr.payload).unwrap();
        let dec_mtorr =
            decrypt_nwk_frame(mac_mtorr.payload, &TEST_NWK_KEY, Some(COORD_IEEE)).unwrap();
        assert_eq!(dec_mtorr.payload[0], NWK_CMD_ROUTE_REQUEST);
        assert_eq!(
            dec_mtorr.header.radius, 30,
            "MTORR broadcast must retain radius=30"
        );

        // 2. Ungrouped light bypasses the 100 ms coalesce window and emits immediately on tick(0).
        let mut shaper = StormShaper::new(StormShaperConfig::default());
        shaper.register_group(0x1001, [0x2001, 0x2002]);
        assert!(shaper.enqueue_light_on_off(0x9999, true, 0));
        let immediate = shaper.tick(0);
        assert_eq!(
            immediate.len(),
            1,
            "ungrouped light must emit without 100 ms coalesce delay"
        );
        match &immediate[0] {
            ScheduledTx::Unicast(u) => assert_eq!(u.dst_addr, 0x9999),
            other => panic!("expected immediate unicast for 0x9999, got {:?}", other),
        }
    }

    #[test]
    fn nwk_fast_rejoin_reuses_known_short_and_enforces_rfd_capacity() {
        let cfg = ZigbeeHostConfig::new(0x1A62, COORD_IEEE, TEST_NWK_KEY, 15);
        let mut host = ZigbeeHost::new(cfg);

        // 1. Seed a known router 0x2222 <-> router_ieee via Device_annce.
        let router_ieee = 0x0015_8D00_AAAA_0001u64;
        let annce = DeviceAnnce {
            tsn: 1,
            nwk_addr: 0x2222,
            ieee_addr: router_ieee,
            capability: 0b1000_1110, // FFD + mains + rx_on + alloc_addr
        };
        let mut zdo_aps =
            ApsHeader::zdo(ApsDeliveryMode::Broadcast, ZDO_DEVICE_ANNCE, 1, false).encode();
        zdo_aps.extend_from_slice(&annce.encode());
        let annce_rx = wrap_device_spinel_data(
            0x1A62,
            0x2222,
            router_ieee,
            &TEST_NWK_KEY,
            1,
            NwkFrameType::Data,
            &zdo_aps,
        );
        host.handle_spinel_rx(&annce_rx, 10_000).unwrap();

        // 2. Router sends secured NWK Rejoin Request (0x06) even while Permit-Join is closed ->
        //    fast-rejoins immediately reusing 0x2222 with NWK Rejoin Response (0x07).
        let rejoin_req = build_rejoin_request_cmd(&RejoinRequestCmd {
            capability: 0b1000_1110, // FFD
        });
        assert_eq!(
            parse_rejoin_request_cmd(&rejoin_req).unwrap(),
            RejoinRequestCmd {
                capability: 0b1000_1110
            }
        );
        let rejoin_rx = wrap_device_spinel_data(
            0x1A62,
            0x2222,
            router_ieee,
            &TEST_NWK_KEY,
            2,
            NwkFrameType::Command,
            &rejoin_req,
        );
        let ev = host.handle_spinel_rx(&rejoin_rx, 20_000).unwrap();
        assert_eq!(
            ev,
            HostEvent::RejoinResponded {
                device_ieee: router_ieee,
                assigned_short: 0x2222,
                status: MAC_ASSOC_STATUS_SUCCESS,
            }
        );

        let tx = host.tick(20_000);
        assert_eq!(tx.len(), 1);
        let sp = decode_spinel_frame(&tx[0]).unwrap();
        let mac = parse_frame(sp.payload).unwrap();
        let dec = decrypt_nwk_frame(mac.payload, &TEST_NWK_KEY, Some(COORD_IEEE)).unwrap();
        assert_eq!(dec.header.frame_ctrl.frame_type, NwkFrameType::Command);
        assert_eq!(dec.header.radius, 30);
        assert_eq!(dec.header.dst_ieee, Some(router_ieee));
        let rsp = parse_rejoin_response_cmd(&dec.payload).unwrap();
        assert_eq!(
            rsp,
            RejoinResponseCmd {
                network_addr: 0x2222,
                status: MAC_ASSOC_STATUS_SUCCESS,
            }
        );

        // 3. RFD Rejoin Request with max_end_device_children = 0 -> PAN_AT_CAPACITY (0x01).
        let rfd_ieee = 0x0015_8D00_BBBB_0002u64;
        let rfd_rejoin = build_rejoin_request_cmd(&RejoinRequestCmd {
            capability: 0b1000_0000, // RFD
        });
        let rfd_rx = wrap_device_spinel_data(
            0x1A62,
            0x3333,
            rfd_ieee,
            &TEST_NWK_KEY,
            1,
            NwkFrameType::Command,
            &rfd_rejoin,
        );
        let ev_rfd = host.handle_spinel_rx(&rfd_rx, 30_000).unwrap();
        assert_eq!(
            ev_rfd,
            HostEvent::RejoinResponded {
                device_ieee: rfd_ieee,
                assigned_short: 0xFFFF,
                status: MAC_ASSOC_STATUS_PAN_AT_CAPACITY,
            }
        );
        let tx_rfd = host.tick(30_000);
        assert_eq!(tx_rfd.len(), 1);
        let sp_rfd = decode_spinel_frame(&tx_rfd[0]).unwrap();
        let mac_rfd = parse_frame(sp_rfd.payload).unwrap();
        let dec_rfd = decrypt_nwk_frame(mac_rfd.payload, &TEST_NWK_KEY, Some(COORD_IEEE)).unwrap();
        let rsp_rfd = parse_rejoin_response_cmd(&dec_rfd.payload).unwrap();
        assert_eq!(rsp_rfd.status, MAC_ASSOC_STATUS_PAN_AT_CAPACITY);
        assert_eq!(rsp_rfd.network_addr, 0xFFFF);
    }

    #[test]
    fn mac_association_reuses_existing_valid_short_address() {
        let cfg = ZigbeeHostConfig::new(0x1A62, COORD_IEEE, TEST_NWK_KEY, 15);
        let mut host = ZigbeeHost::new(cfg);
        host.permit_join(60, 1_000);

        let build_assoc = |ieee: u64| -> Vec<u8> {
            let payload = [MAC_CMD_ASSOCIATION_REQUEST, 0b1000_1110]; // FFD
            let builder = FrameBuilder {
                fcf: FrameControl {
                    frame_type: FrameType::MacCommand,
                    security_enabled: false,
                    frame_pending: false,
                    ack_request: true,
                    pan_id_compression: false,
                    seq_num_suppression: false,
                    ie_present: false,
                    dst_addr_mode: AddrMode::Short,
                    frame_version: FrameVersion::Ieee2003,
                    src_addr_mode: AddrMode::Extended,
                },
                seq_num: Some(1),
                dst_pan_id: Some(0x1A62),
                dst_addr: Addr::Short(COORDINATOR_SHORT_ADDR),
                src_pan_id: Some(0xFFFF),
                src_addr: Addr::Extended(ieee),
                aux_security: None,
                header_ies: &[],
                payload: &payload,
            };
            let mut psdu = [0u8; MAX_PSDU_LEN];
            let len = build_frame(&builder, &mut psdu).unwrap();
            let sp = SpinelFrame {
                header: SpinelHeader::new(Iid::Zigbee, 0),
                cmd: SpinelCmd::PropValueIs,
                prop: Some(SpinelProp::StreamRaw),
                payload: &psdu[..len],
            };
            let mut raw = vec![0u8; len + 16];
            let sp_len = encode_spinel_frame(&sp, &mut raw).unwrap();
            raw.truncate(sp_len);
            raw
        };

        let ffd_ieee = 0x0015_8D00_7777_0001u64;
        let first = host
            .handle_spinel_rx(&build_assoc(ffd_ieee), 2_000)
            .unwrap();
        assert_eq!(
            first,
            HostEvent::AssociationResponded {
                device_ieee: ffd_ieee,
                assigned_short: 0x1000,
                status: MAC_ASSOC_STATUS_SUCCESS,
            }
        );
        // Re-associating the same FFD reuses 0x1000 rather than allocating 0x1001.
        let second = host
            .handle_spinel_rx(&build_assoc(ffd_ieee), 3_000)
            .unwrap();
        assert_eq!(
            second,
            HostEvent::AssociationResponded {
                device_ieee: ffd_ieee,
                assigned_short: 0x1000,
                status: MAC_ASSOC_STATUS_SUCCESS,
            }
        );
        assert_eq!(host.short_to_ieee(0x1000), Some(ffd_ieee));
        assert_eq!(host.short_to_ieee(0x1001), None);
    }

    #[test]
    fn beacon_response_rate_limit_cooldown_closed_100ms_and_open_50ms() {
        let cfg = ZigbeeHostConfig::new(0x1A62, COORD_IEEE, TEST_NWK_KEY, 15);
        let mut host = ZigbeeHost::new(cfg);

        let build_beacon_req = |seq: u8| -> Vec<u8> {
            let builder = FrameBuilder {
                fcf: FrameControl {
                    frame_type: FrameType::MacCommand,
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
                payload: &[MAC_CMD_BEACON_REQUEST],
            };
            let mut psdu = [0u8; MAX_PSDU_LEN];
            let len = build_frame(&builder, &mut psdu).unwrap();
            let sp = SpinelFrame {
                header: SpinelHeader::new(Iid::Zigbee, 0),
                cmd: SpinelCmd::PropValueIs,
                prop: Some(SpinelProp::StreamRaw),
                payload: &psdu[..len],
            };
            let mut raw = vec![0u8; len + 16];
            let sp_len = encode_spinel_frame(&sp, &mut raw).unwrap();
            raw.truncate(sp_len);
            raw
        };

        // Permit-join CLOSED -> 100 ms cooldown.
        assert!(matches!(
            host.handle_spinel_rx(&build_beacon_req(1), 10_000).unwrap(),
            HostEvent::BeaconRequestReplied { .. }
        ));
        assert_eq!(host.tick(10_000).len(), 1);

        // At +99_999 us (< 100 ms): throttled, no TX emitted.
        assert_eq!(
            host.handle_spinel_rx(&build_beacon_req(2), 109_999)
                .unwrap(),
            HostEvent::BeaconRequestThrottled
        );
        assert!(host.tick(109_999).is_empty());

        // At +100_000 us (== 100 ms): allowed.
        assert!(matches!(
            host.handle_spinel_rx(&build_beacon_req(3), 110_000)
                .unwrap(),
            HostEvent::BeaconRequestReplied { .. }
        ));
        assert_eq!(host.tick(110_000).len(), 1);

        // Permit-join OPEN -> 50 ms cooldown.
        host.permit_join(60, 110_000);
        // At +49_999 us (< 50 ms): throttled.
        assert_eq!(
            host.handle_spinel_rx(&build_beacon_req(4), 159_999)
                .unwrap(),
            HostEvent::BeaconRequestThrottled
        );
        // At +50_000 us (== 50 ms): allowed!
        assert!(matches!(
            host.handle_spinel_rx(&build_beacon_req(5), 160_000)
                .unwrap(),
            HostEvent::BeaconRequestReplied { .. }
        ));
        assert_eq!(host.tick(160_000).len(), 1);
    }

    #[test]
    fn pending_verification_expires_after_two_seconds_unblocking_group_coalescing() {
        let mut shaper = StormShaper::new(StormShaperConfig::default());
        shaper.set_verification_sweep(true, 150_000, 25_000);
        shaper.register_group(0x1055, [0x8101, 0x8102, 0x8103]);

        // 1. Groupcast ON for all 3 bulbs at t = 100_000 -> 3 pending verifications.
        for addr in [0x8101, 0x8102, 0x8103] {
            assert!(shaper.enqueue_light_on_off(addr, true, 0));
        }
        assert_eq!(shaper.tick(100_000).len(), 1);
        assert_eq!(shaper.pending_verifications(), 3);

        // Confirm 0x8102 and 0x8103; leave 0x8101 to be probed.
        shaper.confirm_light_state(0x8102, true, 110_000);
        shaper.confirm_light_state(0x8103, true, 110_000);
        assert_eq!(shaper.pending_verifications(), 1);

        // 2. At t = 250_000, verification probe for 0x8101 is emitted.
        let probes = shaper.tick(250_000);
        assert_eq!(probes.len(), 1);
        let probe_cnt = match &probes[0] {
            ScheduledTx::Unicast(u) => {
                assert_eq!(u.dst_addr, 0x8101);
                u.aps_counter
            }
            other => panic!("expected verification probe unicast, got {:?}", other),
        };

        // 3. Device sends APS ACK, but ZCL ReadAttributesResponse is lost over the air!
        assert!(shaper.on_aps_ack(0x8101, probe_cnt));
        assert_eq!(shaper.in_flight_count(), 0);
        assert_eq!(shaper.pending_verifications(), 1);

        // Before 2 s timeout (t = 2_249_999): entry is still present.
        assert!(shaper.tick(2_249_999).is_empty());
        assert_eq!(shaper.pending_verifications(), 1);

        // At 2 s timeout (t = 2_250_000): stale PendingVerification expires automatically!
        assert!(shaper.tick(2_250_000).is_empty());
        assert_eq!(shaper.pending_verifications(), 0);

        // Now a partial-group OFF command for 0x8102 + 0x8103 (with 0x8101 freshly known OFF)
        // is no longer blocked by the stale expected_on=true verification and coalesces into a Groupcast!
        shaper.update_light_state_at(0x8101, false, 2_260_000);
        assert!(shaper.enqueue_light_on_off(0x8102, false, 2_260_000));
        assert!(shaper.enqueue_light_on_off(0x8103, false, 2_260_000));
        let coalesced = shaper.tick(2_360_000);
        assert_eq!(
            coalesced,
            vec![ScheduledTx::GroupcastOnOff {
                group_id: 0x1055,
                on: false,
            }]
        );
    }

    fn wrap_unsecured_nwk_spinel(
        pan_id: u16,
        mac_src: u16,
        nwk_src: u16,
        src_ieee: Option<u64>,
        frame_type: NwkFrameType,
        payload: &[u8],
    ) -> Vec<u8> {
        let mut nwk_fcf = if frame_type == NwkFrameType::Command {
            NwkFrameControl::command_secured()
        } else {
            NwkFrameControl::data_secured()
        };
        nwk_fcf.security = false;
        nwk_fcf.src_ieee = src_ieee.is_some();
        let nwk_hdr = NwkHeader {
            frame_ctrl: nwk_fcf,
            dst_addr: COORDINATOR_SHORT_ADDR,
            src_addr: nwk_src,
            radius: 1,
            seq_num: 10,
            dst_ieee: None,
            src_ieee,
            multicast_ctrl: None,
            source_route: None,
        };
        let mut nwk_bytes = nwk_hdr.encode();
        nwk_bytes.extend_from_slice(payload);

        let mac_builder = FrameBuilder {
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
            seq_num: Some(11),
            dst_pan_id: Some(pan_id),
            dst_addr: Addr::Short(COORDINATOR_SHORT_ADDR),
            src_pan_id: None,
            src_addr: Addr::Short(mac_src),
            aux_security: None,
            header_ies: &[],
            payload: &nwk_bytes,
        };
        let mut psdu = [0u8; MAX_PSDU_LEN];
        let psdu_len = build_frame(&mac_builder, &mut psdu).unwrap();
        let sp = SpinelFrame {
            header: SpinelHeader::new(Iid::Zigbee, 0),
            cmd: SpinelCmd::PropValueIs,
            prop: Some(SpinelProp::StreamRaw),
            payload: &psdu[..psdu_len],
        };
        let mut raw = vec![0u8; psdu_len + 16];
        let sp_len = encode_spinel_frame(&sp, &mut raw).unwrap();
        raw.truncate(sp_len);
        raw
    }

    #[test]
    fn phase3_unsecured_tc_rejoin_known_vs_unknown_and_non_rejoin_rejected() {
        let cfg = ZigbeeHostConfig::new(0x1A62, COORD_IEEE, TEST_NWK_KEY, 15);
        let mut host = ZigbeeHost::new(cfg);

        // 1. Unknown device sending unsecured NWK Rejoin Request with Permit-Join CLOSED ->
        //    denied with PAN_ACCESS_DENIED, ZERO table poisoning, NO Transport-Key.
        let unknown_ieee = 0x0015_8D00_DEAD_BEEFu64;
        let req_bytes = build_rejoin_request_cmd(&RejoinRequestCmd {
            capability: 0b0000_1110, // FFD + mains + rx_on_when_idle
        });
        let unknown_rx = wrap_unsecured_nwk_spinel(
            0x1A62,
            0x3333,
            0x3333,
            Some(unknown_ieee),
            NwkFrameType::Command,
            &req_bytes,
        );
        let ev = host.handle_spinel_rx(&unknown_rx, 1_000).unwrap();
        assert_eq!(
            ev,
            HostEvent::RejoinResponded {
                device_ieee: unknown_ieee,
                assigned_short: 0xFFFF,
                status: MAC_ASSOC_STATUS_PAN_ACCESS_DENIED,
            }
        );
        assert!(host.neighbors().get(0x3333).is_none());
        assert_eq!(host.short_to_ieee(0x3333), None);
        let tx = host.tick(1_000);
        // Only the unsecured RejoinResponse(PAN_ACCESS_DENIED), NO Transport-Key.
        assert_eq!(tx.len(), 1);
        let sp = decode_spinel_frame(&tx[0]).unwrap();
        let mac = parse_frame(sp.payload).unwrap();
        let (nwk_hdr, nwk_len) = NwkHeader::parse(mac.payload).unwrap();
        assert!(!nwk_hdr.frame_ctrl.security);
        let rsp = parse_rejoin_response_cmd(&mac.payload[nwk_len..]).unwrap();
        assert_eq!(rsp.status, MAC_ASSOC_STATUS_PAN_ACCESS_DENIED);

        // 2. Unsecured non-Rejoin NWK command (Leave) MUST still be rejected with SecurityNotEnabled.
        let leave_bytes = build_leave_cmd(&LeaveCmd {
            remove_children: false,
            request: false,
            rejoin: false,
        });
        let unsec_leave = wrap_unsecured_nwk_spinel(
            0x1A62,
            0x3333,
            0x3333,
            Some(unknown_ieee),
            NwkFrameType::Command,
            &leave_bytes,
        );
        assert_eq!(
            host.handle_spinel_rx(&unsec_leave, 2_000),
            Err(HostError::Nwk(NwkError::SecurityNotEnabled))
        );

        // 3. Known device (registered install code) sending unsecured TC Rejoin Request with
        //    Permit-Join CLOSED -> RejoinResponse(SUCCESS) + APS-encrypted Transport-Key(NWK)!
        let install_code: [u8; 18] = [
            0x83, 0xFE, 0xD3, 0x40, 0x7A, 0x93, 0x97, 0x23, 0xA5, 0xC6, 0x39, 0xB2, 0x69, 0x16,
            0xD5, 0x05, 0xC3, 0xB5,
        ];
        let dev_key = host
            .register_install_code(DEVICE_IEEE, &install_code)
            .unwrap();
        let known_rx = wrap_unsecured_nwk_spinel(
            0x1A62,
            0x4444,
            0x4444,
            Some(DEVICE_IEEE),
            NwkFrameType::Command,
            &req_bytes,
        );
        let ev2 = host.handle_spinel_rx(&known_rx, 3_000).unwrap();
        assert_eq!(
            ev2,
            HostEvent::RejoinResponded {
                device_ieee: DEVICE_IEEE,
                assigned_short: 0x4444,
                status: MAC_ASSOC_STATUS_SUCCESS,
            }
        );
        assert_eq!(host.short_to_ieee(0x4444), Some(DEVICE_IEEE));
        let tx2 = host.tick(3_000);
        assert_eq!(tx2.len(), 2, "expected RejoinResponse + Transport-Key(NWK)");
        // Frame 0: RejoinResponse(SUCCESS)
        let mac0 = parse_frame(decode_spinel_frame(&tx2[0]).unwrap().payload).unwrap();
        let (_, nwk0_len) = NwkHeader::parse(mac0.payload).unwrap();
        let rsp0 = parse_rejoin_response_cmd(&mac0.payload[nwk0_len..]).unwrap();
        assert_eq!(rsp0.status, MAC_ASSOC_STATUS_SUCCESS);
        assert_eq!(rsp0.network_addr, 0x4444);
        // Frame 1: Transport-Key(NWK) encrypted with dev_key
        let mac1 = parse_frame(decode_spinel_frame(&tx2[1]).unwrap().payload).unwrap();
        let (_, nwk1_len) = NwkHeader::parse(mac1.payload).unwrap();
        let (_, _, tk_cmd) =
            parse_transport_key_aps(&mac1.payload[nwk1_len..], &dev_key, Some(COORD_IEEE)).unwrap();
        assert_eq!(tk_cmd.network_key, TEST_NWK_KEY);
        assert_eq!(tk_cmd.dst_ieee, DEVICE_IEEE);
    }

    #[test]
    fn phase3_end_device_timeout_req_rsp_valid_and_invalid() {
        let cfg = ZigbeeHostConfig::new(0x1A62, COORD_IEEE, TEST_NWK_KEY, 15);
        let mut host = ZigbeeHost::new(cfg);

        // Valid timeout index 3 (8 minutes = 480 s)
        let req = build_end_device_timeout_req_cmd(&EndDeviceTimeoutReqCmd {
            requested_timeout: 3,
            end_device_config: 0x00,
        });
        let rx = wrap_device_spinel_data(
            0x1A62,
            0x2222,
            DEVICE_IEEE,
            &TEST_NWK_KEY,
            1,
            NwkFrameType::Command,
            &req,
        );
        let ev = host.handle_spinel_rx(&rx, 1_000).unwrap();
        assert_eq!(
            ev,
            HostEvent::NwkCommand {
                src_addr: 0x2222,
                cmd_id: NWK_CMD_END_DEVICE_TIMEOUT_REQ,
            }
        );
        assert_eq!(host.end_device_timeout(0x2222), Some(3));
        assert_eq!(host.end_device_timeout_secs(0x2222), Some(480));

        let tx = host.tick(1_000);
        assert_eq!(tx.len(), 1);
        let mac = parse_frame(decode_spinel_frame(&tx[0]).unwrap().payload).unwrap();
        let dec = decrypt_nwk_frame(mac.payload, &TEST_NWK_KEY, None).unwrap();
        let rsp = parse_end_device_timeout_rsp_cmd(&dec.payload).unwrap();
        assert_eq!(rsp.status, ED_TIMEOUT_STATUS_SUCCESS);
        assert_eq!(
            rsp.parent_info,
            ED_TIMEOUT_PARENT_MAC_DATA_POLL_KEEPALIVE
                | ED_TIMEOUT_PARENT_END_DEVICE_TIMEOUT_REQ_KEEPALIVE
        );

        // Invalid timeout index 15 -> INCORRECT_VALUE, parent_info = 0
        let bad_req = build_end_device_timeout_req_cmd(&EndDeviceTimeoutReqCmd {
            requested_timeout: 15,
            end_device_config: 0x00,
        });
        let bad_rx = wrap_device_spinel_data(
            0x1A62,
            0x2223,
            DEVICE_IEEE + 1,
            &TEST_NWK_KEY,
            1,
            NwkFrameType::Command,
            &bad_req,
        );
        host.handle_spinel_rx(&bad_rx, 2_000).unwrap();
        assert_eq!(host.end_device_timeout(0x2223), None);
        let bad_tx = host.tick(2_000);
        assert_eq!(bad_tx.len(), 1);
        let mac2 = parse_frame(decode_spinel_frame(&bad_tx[0]).unwrap().payload).unwrap();
        let dec2 = decrypt_nwk_frame(mac2.payload, &TEST_NWK_KEY, None).unwrap();
        let rsp2 = parse_end_device_timeout_rsp_cmd(&dec2.payload).unwrap();
        assert_eq!(rsp2.status, ED_TIMEOUT_STATUS_INCORRECT_VALUE);
        assert_eq!(rsp2.parent_info, 0);
    }

    #[test]
    fn phase3_periodic_top20_ffd_link_status_and_stale_router_eviction() {
        let cfg = ZigbeeHostConfig::new(0x1A62, COORD_IEEE, TEST_NWK_KEY, 15);
        let mut host = ZigbeeHost::new(cfg);

        // Add 25 routers + 5 RFDs via ZDO Device_annce
        for i in 0..25u16 {
            let short = 0x2000 + (24 - i); // reverse order to verify ascending sort
            let annce = DeviceAnnce {
                tsn: (i as u8) + 1,
                nwk_addr: short,
                ieee_addr: 0x0015_8D00_1000_0000 + u64::from(i),
                capability: 0b0000_1110, // FFD Router
            };
            let mut zdo_aps = ApsHeader::zdo(
                ApsDeliveryMode::Broadcast,
                ZDO_DEVICE_ANNCE,
                (i as u8) + 1,
                false,
            )
            .encode();
            zdo_aps.extend_from_slice(&annce.encode());
            let rx = wrap_device_spinel_data(
                0x1A62,
                short,
                annce.ieee_addr,
                &TEST_NWK_KEY,
                1,
                NwkFrameType::Data,
                &zdo_aps,
            );
            host.handle_spinel_rx(&rx, 100).unwrap();
        }
        for i in 0..5u16 {
            let short = 0x3000 + i;
            let annce = DeviceAnnce {
                tsn: (i as u8) + 1,
                nwk_addr: short,
                ieee_addr: 0x0015_8D00_2000_0000 + u64::from(i),
                capability: 0b0000_0000, // RFD EndDevice
            };
            let mut zdo_aps = ApsHeader::zdo(
                ApsDeliveryMode::Broadcast,
                ZDO_DEVICE_ANNCE,
                (i as u8) + 1,
                false,
            )
            .encode();
            zdo_aps.extend_from_slice(&annce.encode());
            let rx = wrap_device_spinel_data(
                0x1A62,
                short,
                annce.ieee_addr,
                &TEST_NWK_KEY,
                1,
                NwkFrameType::Data,
                &zdo_aps,
            );
            host.handle_spinel_rx(&rx, 100).unwrap();
        }
        assert_eq!(host.neighbors().len(), 30);

        // Enable periodic 15s Link Status and tick at t = 1_000 -> Top-20 FFD routers ascending!
        host.set_periodic_link_status(true);
        let frames = host.tick(1_000);
        assert_eq!(frames.len(), 1);
        let mac = parse_frame(decode_spinel_frame(&frames[0]).unwrap().payload).unwrap();
        let dec = decrypt_nwk_frame(mac.payload, &TEST_NWK_KEY, None).unwrap();
        assert_eq!(dec.header.radius, 1);
        let (first, last, entries) = parse_link_status_cmd(&dec.payload).unwrap();
        assert!(first && last);
        assert_eq!(entries.len(), LINK_STATUS_MAX_ENTRIES);
        for e in &entries {
            assert!(
                e.neighbor_addr < 0x3000,
                "RFD must be excluded from Link Status"
            );
        }
        for pair in entries.windows(2) {
            assert!(
                pair[0].neighbor_addr < pair[1].neighbor_addr,
                "Link Status entries must be strictly ascending by short_addr"
            );
        }

        // Before 15s -> no second Link Status
        assert!(host.tick(1_000 + LINK_STATUS_PERIOD_US - 1).is_empty());

        // Refresh router 0x2000 via incoming Link Status at t = 20s; leave all others silent
        let ls_in = build_link_status_cmd(&[], true, true);
        let ls_rx = wrap_device_spinel_data(
            0x1A62,
            0x2000,
            0x0015_8D00_1000_0000 + 24,
            &TEST_NWK_KEY,
            2,
            NwkFrameType::Command,
            &ls_in,
        );
        host.handle_spinel_rx(&ls_rx, 1_000 + LINK_STATUS_PERIOD_US + 1_000)
            .unwrap();

        // Advance two more 15s ticks (total 3 misses for silent routers -> evicted!).
        let _ = host.tick(1_000 + LINK_STATUS_PERIOD_US);
        let _ = host.tick(1_000 + 2 * LINK_STATUS_PERIOD_US);
        // Silent routers hit age == 3 and were evicted; refreshed router 0x2000 survives!
        assert!(host.neighbors().get(0x2000).is_some());
        assert!(host.neighbors().get(0x2001).is_none());
        // RFDs are NOT evicted by router aging
        assert!(host.neighbors().get(0x3000).is_some());
    }

    #[test]
    fn phase3_bounded_multi_route_failover_and_fallback_seeding() {
        // 1. Bounded K <= 3 routes per destination + failover
        let mut cache = SourceRouteCache::new();
        cache.insert(0x5000, vec![0x1001], 100);
        cache.insert(0x5000, vec![0x1002], 200);
        cache.insert(0x5000, vec![0x1003], 300);
        cache.insert(0x5000, vec![0x1004], 400);
        assert_eq!(cache.get_all(0x5000).len(), MAX_SOURCE_ROUTES_PER_DEST);
        assert_eq!(cache.get_relays(0x5000), Some(&[0x1004][..]));
        // Failover promotes backup #2 (0x1003), then #3 (0x1002), then empty.
        assert!(cache.failover(0x5000));
        assert_eq!(cache.get_relays(0x5000), Some(&[0x1003][..]));
        assert!(cache.failover(0x5000));
        assert_eq!(cache.get_relays(0x5000), Some(&[0x1002][..]));
        assert!(!cache.failover(0x5000));
        assert_eq!(cache.get_relays(0x5000), None);

        // 2. Fallback source-route seeding from mac.src_short on routed incoming frame
        let cfg = ZigbeeHostConfig::new(0x1A62, COORD_IEEE, TEST_NWK_KEY, 15);
        let mut host = ZigbeeHost::new(cfg);
        let relay_short = 0x1111u16;
        let relay_ieee = 0x0015_8D00_AAAA_0001u64;
        let leaf_short = 0x2222u16;
        let leaf_ieee = 0x0015_8D00_AAAA_0002u64;

        let zcl_report = build_zcl_report_attributes(
            1,
            &[AttributeReport {
                attr_id: 0x0000,
                value: ZclValue::Bool(true),
            }],
        );
        let mut aps_bytes = ApsHeader::unicast_ha(1, 1, CLUSTER_ON_OFF, 1, false).encode();
        aps_bytes.extend_from_slice(&zcl_report);
        let mut nwk_fcf = NwkFrameControl::data_secured();
        nwk_fcf.src_ieee = true;
        let nwk_hdr = NwkHeader {
            frame_ctrl: nwk_fcf,
            dst_addr: COORDINATOR_SHORT_ADDR,
            src_addr: leaf_short,
            radius: 10,
            seq_num: 1,
            dst_ieee: None,
            src_ieee: Some(leaf_ieee),
            multicast_ctrl: None,
            source_route: None,
        };
        let aux = NwkAuxSecHeader::network_key(1, relay_ieee, 0);
        let enc_nwk = encrypt_nwk_frame(&nwk_hdr, &aux, &aps_bytes, &TEST_NWK_KEY).unwrap();
        let mac_builder = FrameBuilder {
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
            seq_num: Some(1),
            dst_pan_id: Some(0x1A62),
            dst_addr: Addr::Short(COORDINATOR_SHORT_ADDR),
            src_pan_id: None,
            src_addr: Addr::Short(relay_short),
            aux_security: None,
            header_ies: &[],
            payload: &enc_nwk,
        };
        let mut psdu = [0u8; MAX_PSDU_LEN];
        let psdu_len = build_frame(&mac_builder, &mut psdu).unwrap();
        let sp = SpinelFrame {
            header: SpinelHeader::new(Iid::Zigbee, 0),
            cmd: SpinelCmd::PropValueIs,
            prop: Some(SpinelProp::StreamRaw),
            payload: &psdu[..psdu_len],
        };
        let mut raw = vec![0u8; psdu_len + 16];
        let sp_len = encode_spinel_frame(&sp, &mut raw).unwrap();
        raw.truncate(sp_len);

        host.handle_spinel_rx(&raw, 1_000).unwrap();
        assert_eq!(
            host.source_routes().get_relays(leaf_short),
            Some(&[relay_short][..])
        );

        // 3. Fallback source-route seeding on Update-Device prepending parent16
        host.permit_join(60, 2_000);
        let grandchild_short = 0x3333u16;
        let grandchild_ieee = 0x0015_8D00_AAAA_0003u64;
        let upd = UpdateDeviceCommand {
            device_ieee: grandchild_ieee,
            device_short: grandchild_short,
            status: UpdateDeviceStatus::StandardUnsecuredJoin,
        };
        // leaf_short already has source route [relay_short], so grandchild behind leaf_short
        // gets [leaf_short, relay_short]!
        host.handle_update_device(leaf_short, upd, 2_500).unwrap();
        assert_eq!(
            host.source_routes().get_relays(grandchild_short),
            Some(&[leaf_short, relay_short][..])
        );
    }

    #[test]
    fn phase3_nwk_frame_counter_wrap_to_zero() {
        let cfg = ZigbeeHostConfig::new(0x1A62, COORD_IEEE, TEST_NWK_KEY, 15);
        let mut host = ZigbeeHost::new(cfg);
        host.restore_incoming_frame_counters(&[(DEVICE_IEEE, u32::MAX)]);

        let ls = build_link_status_cmd(&[], true, true);
        // Zigbee PRO §4.3.1.2 & AES-CCM* nonce uniqueness: u32::MAX -> 0 wrap MUST be rejected!
        let rx_zero = wrap_device_spinel_data(
            0x1A62,
            0x2222,
            DEVICE_IEEE,
            &TEST_NWK_KEY,
            0,
            NwkFrameType::Command,
            &ls,
        );
        assert_eq!(
            host.handle_spinel_rx(&rx_zero, 1_000),
            Err(HostError::Nwk(NwkError::ReplayDetected))
        );

        // FC == 1 while previous == u32::MAX MUST also be rejected as ReplayDetected!
        let rx_one = wrap_device_spinel_data(
            0x1A62,
            0x2222,
            DEVICE_IEEE,
            &TEST_NWK_KEY,
            1,
            NwkFrameType::Command,
            &ls,
        );
        assert_eq!(
            host.handle_spinel_rx(&rx_one, 2_000),
            Err(HostError::Nwk(NwkError::ReplayDetected))
        );
    }

    #[test]
    fn phase3_aps_dup_table_and_host_dedup_before_ack_and_dispatch() {
        // 1. Direct ApsDupTable O(1) TTL + front-pruning check
        let mut dup = ApsDupTable::new(APS_DUP_TTL_US);
        assert!(!dup.check_and_insert(0x1234, 7, 1_000));
        assert!(dup.check_and_insert(0x1234, 7, 1_000 + APS_DUP_TTL_US - 1));
        assert!(!dup.check_and_insert(0x1235, 7, 2_000)); // different src16
        assert!(!dup.check_and_insert(0x1234, 7, 1_000 + APS_DUP_TTL_US)); // expired -> fresh
        assert_eq!(dup.len(), 2);

        // 2. End-to-end ZigbeeHost dedup suppresses ZCL dispatch while still sending mandatory
        //    APS ACK per Zigbee PRO §2.2.8.4.2 when ack_request == true.
        let cfg = ZigbeeHostConfig::new(0x1A62, COORD_IEEE, TEST_NWK_KEY, 15);
        let mut host = ZigbeeHost::new(cfg);
        let report = build_zcl_report_attributes(
            1,
            &[AttributeReport {
                attr_id: 0x0000,
                value: ZclValue::Bool(true),
            }],
        );
        let mut aps = ApsHeader::unicast_ha(1, 1, CLUSTER_ON_OFF, 0x42, true).encode();
        aps.extend_from_slice(&report);

        let rx1 = wrap_device_spinel_data(
            0x1A62,
            0x5555,
            DEVICE_IEEE,
            &TEST_NWK_KEY,
            1,
            NwkFrameType::Data,
            &aps,
        );
        assert!(matches!(
            host.handle_spinel_rx(&rx1, 10_000).unwrap(),
            HostEvent::AttributeReports { .. }
        ));
        assert_eq!(host.tick(10_000).len(), 1, "first RX emits 1 APS ACK");

        // Retransmitted frame with new NWK FC = 2 but SAME (src16=0x5555, aps_counter=0x42) within 8s
        let rx2 = wrap_device_spinel_data(
            0x1A62,
            0x5555,
            DEVICE_IEEE,
            &TEST_NWK_KEY,
            2,
            NwkFrameType::Data,
            &aps,
        );
        assert_eq!(
            host.handle_spinel_rx(&rx2, 50_000).unwrap(),
            HostEvent::DuplicateApsFrame {
                src_addr: 0x5555,
                aps_counter: 0x42,
            }
        );
        let dup_tx = host.tick(50_000);
        assert_eq!(
            dup_tx.len(),
            1,
            "duplicate APS frame with ack_request MUST still emit APS ACK per PRO §2.2.8.4.2"
        );
        let dup_sp = decode_spinel_frame(&dup_tx[0]).unwrap();
        let dup_mac = parse_frame(dup_sp.payload).unwrap();
        let dup_dec = decrypt_nwk_frame(dup_mac.payload, &TEST_NWK_KEY, Some(COORD_IEEE)).unwrap();
        let dup_ack = parse_aps_ack(&dup_dec.payload).unwrap();
        assert_eq!(dup_ack.aps_counter, 0x42);

        // After 8s TTL expires -> accepted again
        let rx3 = wrap_device_spinel_data(
            0x1A62,
            0x5555,
            DEVICE_IEEE,
            &TEST_NWK_KEY,
            3,
            NwkFrameType::Data,
            &aps,
        );
        assert!(matches!(
            host.handle_spinel_rx(&rx3, 10_000 + APS_DUP_TTL_US)
                .unwrap(),
            HostEvent::AttributeReports { .. }
        ));
    }

    #[test]
    fn phase3_auto_generate_tclk_on_request_key_completes_handshake() {
        let mut cfg = ZigbeeHostConfig::new(0x1A62, COORD_IEEE, TEST_NWK_KEY, 15);
        cfg.tclk_rng_seed = Some([0x5Au8; 32]);
        let mut host = ZigbeeHost::new(cfg);

        // Device sends APS-encrypted Request-Key(0x04) WITHOUT register_pending_tclk()!
        let req_cmd = RequestKeyCommand::trust_center_link_key();
        let req_aps = encrypt_aps_cmd_for_test(
            1,
            1,
            DEVICE_IEEE,
            true,
            &ZIGBEE_ALLIANCE_09_KEY,
            &req_cmd.encode(),
        );
        let rx = wrap_device_spinel_data(
            0x1A62,
            0x5555,
            DEVICE_IEEE,
            &TEST_NWK_KEY,
            1,
            NwkFrameType::Data,
            &req_aps,
        );
        assert_eq!(
            host.handle_spinel_rx(&rx, 1_000).unwrap(),
            HostEvent::TclkRequested {
                src_addr: 0x5555,
                device_ieee: DEVICE_IEEE,
            }
        );
        let tx = host.tick(1_000);
        assert_eq!(tx.len(), 1);
        let mac = parse_frame(decode_spinel_frame(&tx[0]).unwrap().payload).unwrap();
        let dec = decrypt_nwk_frame(mac.payload, &TEST_NWK_KEY, None).unwrap();
        let (_, _, tk_link) =
            parse_transport_link_key_aps(&dec.payload, &ZIGBEE_ALLIANCE_09_KEY, Some(COORD_IEEE))
                .unwrap();
        assert_ne!(tk_link.link_key, ZIGBEE_ALLIANCE_09_KEY);
        assert_ne!(tk_link.link_key, TEST_NWK_KEY);

        // Device replies with Verify-Key using the auto-generated TCLK -> promoted!
        let verify = VerifyKeyCommand::for_tclk(DEVICE_IEEE, &tk_link.link_key);
        let mut v_aps = ApsHeader::command(2, false, false).encode();
        v_aps.extend_from_slice(&verify.encode());
        let v_rx = wrap_device_spinel_data(
            0x1A62,
            0x5555,
            DEVICE_IEEE,
            &TEST_NWK_KEY,
            2,
            NwkFrameType::Data,
            &v_aps,
        );
        assert_eq!(
            host.handle_spinel_rx(&v_rx, 2_000).unwrap(),
            HostEvent::TclkVerified {
                device_ieee: DEVICE_IEEE,
            }
        );
        assert_eq!(host.device_link_key(DEVICE_IEEE), tk_link.link_key);
    }

    #[test]
    fn phase3_indirect_tx_cap_16_and_automatic_sleepy_neighbor_routing() {
        let mut cfg = ZigbeeHostConfig::new(0x1A62, COORD_IEEE, TEST_NWK_KEY, 15);
        cfg.max_end_device_children = 2;
        let mut host = ZigbeeHost::new(cfg);
        host.permit_join(60, 0);

        // 1. Cap at MAX_INDIRECT_TX_PER_DEVICE = 16 with oldest-entry eviction
        let sleepy_ieee = 0x0015_8D00_51EE_0001u64;
        for i in 0..20u8 {
            host.enqueue_indirect_tx_at(sleepy_ieee, vec![i], 1_000 + u64::from(i));
        }
        assert_eq!(
            host.indirect_tx_len(sleepy_ieee),
            MAX_INDIRECT_TX_PER_DEVICE
        );

        // Associate sleepy RFD (!rx_on_when_idle, capability = 0x80)
        let assoc_payload = [MAC_CMD_ASSOCIATION_REQUEST, 0b1000_0000];
        let fb = FrameBuilder {
            fcf: FrameControl {
                frame_type: FrameType::MacCommand,
                security_enabled: false,
                frame_pending: false,
                ack_request: true,
                pan_id_compression: false,
                seq_num_suppression: false,
                ie_present: false,
                dst_addr_mode: AddrMode::Short,
                frame_version: FrameVersion::Ieee2003,
                src_addr_mode: AddrMode::Extended,
            },
            seq_num: Some(1),
            dst_pan_id: Some(0x1A62),
            dst_addr: Addr::Short(COORDINATOR_SHORT_ADDR),
            src_pan_id: Some(0xFFFF),
            src_addr: Addr::Extended(sleepy_ieee + 1),
            aux_security: None,
            header_ies: &[],
            payload: &assoc_payload,
        };
        let mut psdu = [0u8; MAX_PSDU_LEN];
        let psdu_len = build_frame(&fb, &mut psdu).unwrap();
        let sp = SpinelFrame {
            header: SpinelHeader::new(Iid::Zigbee, 0),
            cmd: SpinelCmd::PropValueIs,
            prop: Some(SpinelProp::StreamRaw),
            payload: &psdu[..psdu_len],
        };
        let mut raw = vec![0u8; psdu_len + 16];
        let sp_len = encode_spinel_frame(&sp, &mut raw).unwrap();
        raw.truncate(sp_len);

        let sleepy_short = match host.handle_spinel_rx(&raw, 5_000).unwrap() {
            HostEvent::AssociationResponded {
                assigned_short,
                status: MAC_ASSOC_STATUS_SUCCESS,
                ..
            } => assigned_short,
            other => panic!("expected assoc success, got {other:?}"),
        };
        let _ = host.tick(5_000);
        assert!(host.is_sleepy_direct_neighbor(sleepy_short));

        // Command sleepy child -> buffered in indirect_tx_queue (emits src-match insert, NOT StreamRaw!)
        host.command_light_on_off(sleepy_short, true, 6_000);
        let frames = host.tick(6_000);
        assert_eq!(host.indirect_tx_len(sleepy_ieee + 1), 1);
        assert!(frames.iter().all(|f| {
            let d = decode_spinel_frame(f).unwrap();
            d.cmd == SpinelCmd::PropValueInsert
        }));
    }

    #[test]
    fn phase3_zdo_auto_responses_nwk_ieee_power_simple_and_mgmt_lqi_clamped() {
        let cfg = ZigbeeHostConfig::new(0x1A62, COORD_IEEE, TEST_NWK_KEY, 15);
        let mut host = ZigbeeHost::new(cfg);

        // Seed 260 neighbors (> 255) to verify Mgmt_Lqi_rsp clamps total count to 0xFF!
        for i in 0..260u16 {
            let short = 0x1000 + i;
            let annce = DeviceAnnce {
                tsn: 1,
                nwk_addr: short,
                ieee_addr: 0x0015_8D00_5000_0000 + u64::from(i),
                capability: 0b0000_1110,
            };
            let mut zdo_aps = ApsHeader::zdo(
                ApsDeliveryMode::Broadcast,
                ZDO_DEVICE_ANNCE,
                (i % 200) as u8 + 1,
                false,
            )
            .encode();
            zdo_aps.extend_from_slice(&annce.encode());
            let rx = wrap_device_spinel_data(
                0x1A62,
                short,
                annce.ieee_addr,
                &TEST_NWK_KEY,
                1,
                NwkFrameType::Data,
                &zdo_aps,
            );
            host.handle_spinel_rx(&rx, 1_000 + u64::from(i)).unwrap();
        }
        let _ = host.tick(2_000);

        let requester_short = 0x1000u16;
        let requester_ieee = 0x0015_8D00_5000_0000u64;

        let mut send_zdo = |cluster: u16, aps_cnt: u8, nwk_fc: u32, payload: &[u8]| -> Vec<u8> {
            let mut zdo_aps =
                ApsHeader::zdo(ApsDeliveryMode::Unicast, cluster, aps_cnt, false).encode();
            zdo_aps.extend_from_slice(payload);
            let rx = wrap_device_spinel_data(
                0x1A62,
                requester_short,
                requester_ieee,
                &TEST_NWK_KEY,
                nwk_fc,
                NwkFrameType::Data,
                &zdo_aps,
            );
            let ev = host
                .handle_spinel_rx(&rx, 5_000 + u64::from(nwk_fc))
                .unwrap();
            assert!(matches!(
                ev,
                HostEvent::ZdoRequestReplied {
                    cluster_id,
                    ..
                } if cluster_id == cluster
            ));
            let tx = host.tick(5_000 + u64::from(nwk_fc));
            assert_eq!(tx.len(), 1);
            let mac = parse_frame(decode_spinel_frame(&tx[0]).unwrap().payload).unwrap();
            let dec = decrypt_nwk_frame(mac.payload, &TEST_NWK_KEY, None).unwrap();
            let (aps, aps_len) = ApsHeader::parse(&dec.payload).unwrap();
            assert_eq!(aps.cluster_id, Some(cluster | 0x8000));
            dec.payload[aps_len..].to_vec()
        };

        // 1. NWK_addr_req for coordinator
        let nwk_req = NwkAddrReq {
            tsn: 10,
            ieee_addr: COORD_IEEE,
            request_type: 0,
            start_index: 0,
        };
        let nwk_rsp =
            AddrRsp::parse(&send_zdo(ZDO_NWK_ADDR_REQ, 10, 10, &nwk_req.encode())).unwrap();
        assert_eq!(nwk_rsp.status, ZDO_STATUS_SUCCESS);
        assert_eq!(nwk_rsp.nwk_addr, COORDINATOR_SHORT_ADDR);
        assert_eq!(nwk_rsp.ieee_addr, COORD_IEEE);

        // 2. IEEE_addr_req for coordinator
        let ieee_req = IeeeAddrReq {
            tsn: 11,
            nwk_addr_of_interest: COORDINATOR_SHORT_ADDR,
            request_type: 0,
            start_index: 0,
        };
        let ieee_rsp =
            AddrRsp::parse(&send_zdo(ZDO_IEEE_ADDR_REQ, 11, 11, &ieee_req.encode())).unwrap();
        assert_eq!(ieee_rsp.status, ZDO_STATUS_SUCCESS);
        assert_eq!(ieee_rsp.ieee_addr, COORD_IEEE);

        // 3. Power_Desc_req for coordinator
        let pd_rsp = PowerDescRsp::parse(&send_zdo(
            ZDO_POWER_DESC_REQ,
            12,
            12,
            &build_power_desc_req(12, COORDINATOR_SHORT_ADDR),
        ))
        .unwrap();
        assert_eq!(pd_rsp.status, ZDO_STATUS_SUCCESS);
        assert_eq!(pd_rsp.power_descriptor, COORDINATOR_POWER_DESC);

        // 4. Simple_Desc_req for ep 1 (SUCCESS) and ep 9 (INVALID_EP)
        let sd_ok = SimpleDescRsp::parse(&send_zdo(
            ZDO_SIMPLE_DESC_REQ,
            13,
            13,
            &build_simple_desc_req(13, COORDINATOR_SHORT_ADDR, 1),
        ))
        .unwrap();
        assert_eq!(sd_ok.status, ZDO_STATUS_SUCCESS);
        assert_eq!(sd_ok.descriptor.unwrap().profile_id, PROFILE_HA);

        let sd_bad = SimpleDescRsp::parse(&send_zdo(
            ZDO_SIMPLE_DESC_REQ,
            14,
            14,
            &build_simple_desc_req(14, COORDINATOR_SHORT_ADDR, 9),
        ))
        .unwrap();
        assert_eq!(sd_bad.status, ZDO_STATUS_INVALID_EP);
        assert!(sd_bad.descriptor.is_none());

        // 5. Mgmt_Lqi_req with 260 neighbors -> clamped to 0xFF!
        let lqi_rsp = MgmtLqiRsp::parse(&send_zdo(
            ZDO_MGMT_LQI_REQ,
            15,
            15,
            &build_mgmt_lqi_req(15, 0),
        ))
        .unwrap();
        assert_eq!(lqi_rsp.status, ZDO_STATUS_SUCCESS);
        assert_eq!(lqi_rsp.neighbor_table_entries, u8::MAX);
        assert_eq!(lqi_rsp.entries.len(), MGMT_LQI_MAX_ENTRIES_PER_RSP);
    }

    #[test]
    fn phase3_tlv_persistence_snapshot_roundtrip_200_devices() {
        let mut devices = Vec::with_capacity(200);
        for i in 0..200u16 {
            let link_key = if i % 2 == 0 {
                let mut k = [0u8; 16];
                k[0..2].copy_from_slice(&i.to_le_bytes());
                k[15] = 0xA5;
                Some(k)
            } else {
                None
            };
            devices.push(DeviceSnapshotEntry {
                ieee_addr: 0x0015_8D00_7000_0000 + u64::from(i),
                short_addr: 0x1000 + i,
                incoming_nwk_fc: 1000 + u32::from(i),
                incoming_aps_fc: 500 + u32::from(i),
                link_key,
            });
        }
        let snap = CoordinatorSnapshot {
            pan_id: 0x1A62,
            extended_pan_id: COORD_IEEE,
            ext_addr: COORD_IEEE,
            channel: 15,
            nwk_update_id: 3,
            network_key: TEST_NWK_KEY,
            network_key_seq_num: 1,
            outgoing_nwk_fc: 42_000,
            tc_link_key: ZIGBEE_ALLIANCE_09_KEY,
            outgoing_aps_fc: 9_001,
            devices,
        };

        let expected_len = snapshot_encoded_len(&snap);
        let mut too_small = vec![0u8; expected_len - 1];
        assert_eq!(
            encode_snapshot_into(&snap, &mut too_small),
            Err(NvError::BufferTooSmall {
                needed: expected_len,
                available: expected_len - 1,
            })
        );

        let blob = encode_snapshot(&snap);
        assert_eq!(blob.len(), expected_len);
        assert_eq!(&blob[0..4], &SNAPSHOT_MAGIC);

        let decoded = decode_snapshot(&blob).unwrap();
        assert_eq!(decoded, snap);
        assert_eq!(decoded.devices.len(), 200);

        // Corrupt magic & version rejected
        let mut bad_magic = blob.clone();
        bad_magic[0] ^= 0xFF;
        assert_eq!(decode_snapshot(&bad_magic), Err(NvError::BackendError));
        let mut bad_ver = blob.clone();
        bad_ver[4] = 99;
        assert_eq!(decode_snapshot(&bad_ver), Err(NvError::BackendError));

        // ZigbeeHost export_snapshot -> encode -> decode -> restore_snapshot round-trip
        // Use a different initial config/key to prove restore_snapshot updates config + cipher.
        let cfg = ZigbeeHostConfig::new(0x9999, 0x1111_2222_3333_4444, [0xEEu8; 16], 20);
        let mut host = ZigbeeHost::new(cfg);
        host.restore_snapshot(&decoded);
        assert_eq!(host.config().pan_id, 0x1A62);
        assert_eq!(host.config().ext_addr, COORD_IEEE);
        assert_eq!(host.config().channel, 15);
        assert_eq!(host.config().network_key, TEST_NWK_KEY);
        assert_eq!(host.nwk_frame_counter(), 42_000 + SNAPSHOT_FC_SAFETY_JUMP);
        assert_eq!(host.aps_frame_counter(), 9_001 + SNAPSHOT_FC_SAFETY_JUMP);
        assert_eq!(host.short_to_ieee(0x1000), Some(0x0015_8D00_7000_0000));
        assert_eq!(
            host.short_to_ieee(0x1000 + 199),
            Some(0x0015_8D00_7000_0000 + 199)
        );

        let exported = host.export_snapshot();
        assert_eq!(exported.devices.len(), 200);
        let re_blob = encode_snapshot(&exported);
        let re_decoded = decode_snapshot(&re_blob).unwrap();
        assert_eq!(re_decoded.devices.len(), 200);
        assert_eq!(re_decoded.outgoing_nwk_fc, 42_000 + SNAPSHOT_FC_SAFETY_JUMP);
    }

    #[test]
    fn track_d_r23_bit6_preserved_in_nwk_and_aps_ccm() {
        let mut aux = NwkAuxSecHeader::network_key(7, DEVICE_IEEE, 0);
        aux.sec_ctrl_upper = 0x40; // Zigbee PRO r22/r23 reqVerifiedFc bit 6
        assert_eq!(aux.sec_ctrl_wire() & 0x40, 0x40);
        assert_eq!(aux.sec_ctrl_crypto() & 0x40, 0x40);
        let wire = aux.encode_wire();
        let (parsed, _) = NwkAuxSecHeader::parse(&wire).unwrap();
        assert_eq!(parsed.sec_ctrl_upper, 0x40);
        assert_eq!(parsed.sec_ctrl_wire(), aux.sec_ctrl_wire());

        let hdr = NwkHeader {
            frame_ctrl: NwkFrameControl::data_secured(),
            dst_addr: 0x0000,
            src_addr: 0x1234,
            radius: 10,
            seq_num: 7,
            dst_ieee: None,
            src_ieee: None,
            multicast_ctrl: None,
            source_route: None,
        };
        let enc = encrypt_nwk_frame(&hdr, &aux, b"r23-payload", &TEST_NWK_KEY).unwrap();
        let dec = decrypt_nwk_frame(&enc, &TEST_NWK_KEY, None).unwrap();
        assert_eq!(dec.payload, b"r23-payload");
        assert_eq!(dec.aux_sec.unwrap().sec_ctrl_upper, 0x40);
    }

    #[test]
    fn track_d_multihop_device_annce_link_status_repop_loopback_route_cap_fpb_mgmt_rtg_and_fc_helpers(
    ) {
        let mut cfg = ZigbeeHostConfig::new(0x1A62, COORD_IEEE, TEST_NWK_KEY, 15);
        cfg.max_end_device_children = 2;
        let mut host = ZigbeeHost::new(cfg);

        // 1. next_nwk_frame_counter / next_aps_frame_counter helpers
        let n0 = host.next_nwk_frame_counter().unwrap();
        let n1 = host.next_nwk_frame_counter().unwrap();
        assert_eq!(n1, n0 + 1);
        let a0 = host.next_aps_frame_counter().unwrap();
        let a1 = host.next_aps_frame_counter().unwrap();
        assert_eq!(a1, a0 + 1);

        // 2. Relayed (multi-hop) Device_annce updates short_to_ieee but NOT 1-hop neighbors
        let relay_short = 0x2001u16;
        let relay_ieee = 0x0015_8D00_AAAA_0001u64;
        let remote_short = 0x3002u16;
        let remote_ieee = 0x0015_8D00_AAAA_0002u64;
        let annce = DeviceAnnce {
            tsn: 1,
            nwk_addr: remote_short,
            ieee_addr: remote_ieee,
            capability: 0x80, // sleepy RFD
        };
        let mut zdo_aps =
            ApsHeader::zdo(ApsDeliveryMode::Broadcast, ZDO_DEVICE_ANNCE, 1, false).encode();
        zdo_aps.extend_from_slice(&annce.encode());
        let nwk_hdr = NwkHeader {
            frame_ctrl: NwkFrameControl::data_secured(),
            dst_addr: 0xFFFD,
            src_addr: remote_short,
            radius: 10,
            seq_num: 1,
            dst_ieee: None,
            src_ieee: None,
            multicast_ctrl: None,
            source_route: None,
        };
        let nwk_bytes = encrypt_nwk_frame(
            &nwk_hdr,
            &NwkAuxSecHeader::network_key(1, relay_ieee, 0),
            &zdo_aps,
            &TEST_NWK_KEY,
        )
        .unwrap();
        let mut psdu = [0u8; MAX_PSDU_LEN];
        let psdu_len = build_frame(
            &FrameBuilder {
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
                dst_pan_id: Some(0x1A62),
                dst_addr: Addr::Short(0xFFFF),
                src_pan_id: None,
                src_addr: Addr::Short(relay_short),
                aux_security: None,
                header_ies: &[],
                payload: &nwk_bytes,
            },
            &mut psdu,
        )
        .unwrap();
        let mut sp_buf = [0u8; MAX_PSDU_LEN + 16];
        let sp_len = encode_spinel_frame(
            &SpinelFrame {
                header: SpinelHeader::new(Iid::Zigbee, 0),
                cmd: SpinelCmd::PropValueIs,
                prop: Some(SpinelProp::StreamRaw),
                payload: &psdu[..psdu_len],
            },
            &mut sp_buf,
        )
        .unwrap();
        assert_eq!(
            host.handle_spinel_rx(&sp_buf[..sp_len], 1_000).unwrap(),
            HostEvent::DeviceAnnounced(annce)
        );
        assert_eq!(host.short_to_ieee(remote_short), Some(remote_ieee));
        assert!(host.neighbors().get(remote_short).is_none());
        assert!(!host.is_sleepy_direct_neighbor(remote_short));

        // 3. Incoming Link Status from an absent router repopulates it as Router & sets outgoing_cost
        let ls = build_link_status_cmd(
            &[
                LinkStatusEntry {
                    neighbor_addr: COORDINATOR_SHORT_ADDR,
                    incoming_cost: 3,
                    outgoing_cost: 2,
                },
                LinkStatusEntry {
                    neighbor_addr: 0x7777,
                    incoming_cost: 5,
                    outgoing_cost: 6,
                },
            ],
            true,
            true,
        );
        let ls_rx = wrap_device_spinel_data(
            0x1A62,
            relay_short,
            relay_ieee,
            &TEST_NWK_KEY,
            2,
            NwkFrameType::Command,
            &ls,
        );
        host.handle_spinel_rx(&ls_rx, 2_000).unwrap();
        let nb = host
            .neighbors()
            .get(relay_short)
            .expect("router repopulated");
        assert_eq!(nb.device_type, DeviceType::Router);
        assert_eq!(nb.outgoing_cost, 3);
        assert_eq!(host.neighbor_link_cost(0x7777), None);

        // 4. NWK broadcast loopback (nwk.src_addr == 0x0000) is dropped
        let loopback_rx = wrap_device_spinel_data(
            0x1A62,
            COORDINATOR_SHORT_ADDR,
            relay_ieee,
            &TEST_NWK_KEY,
            3,
            NwkFrameType::Command,
            &ls,
        );
        assert_eq!(
            host.handle_spinel_rx(&loopback_rx, 3_000).unwrap(),
            HostEvent::IgnoredMacFrame(FrameType::Data)
        );

        // 5. Route Record cap at MAX_SOURCE_ROUTE_HOPS (12) + skip fallback seeding on Route Record
        let mut too_long = vec![NWK_CMD_ROUTE_RECORD, (MAX_SOURCE_ROUTE_HOPS + 1) as u8];
        for i in 0..=(MAX_SOURCE_ROUTE_HOPS as u16) {
            too_long.extend_from_slice(&(0x4000 + i).to_le_bytes());
        }
        assert_eq!(
            parse_route_record_cmd(&too_long),
            Err(NwkError::BufferTooSmall)
        );
        let mut cache = SourceRouteCache::new();
        cache.insert(0x5555, vec![0x1111; MAX_SOURCE_ROUTE_HOPS + 1], 1_000);
        assert!(cache.get(0x5555).is_none());

        // 6. Coordinator ZDO Mgmt_Rtg_req (0x0032 -> 0x8032) auto-response
        let mut rtg_aps =
            ApsHeader::zdo(ApsDeliveryMode::Unicast, ZDO_MGMT_RTG_REQ, 9, false).encode();
        rtg_aps.extend_from_slice(&build_mgmt_rtg_req(9, 0));
        let rtg_rx = wrap_device_spinel_data(
            0x1A62,
            relay_short,
            relay_ieee,
            &TEST_NWK_KEY,
            4,
            NwkFrameType::Data,
            &rtg_aps,
        );
        assert_eq!(
            host.handle_spinel_rx(&rtg_rx, 4_000).unwrap(),
            HostEvent::ZdoRequestReplied {
                src_addr: relay_short,
                cluster_id: ZDO_MGMT_RTG_REQ,
                tsn: 9,
            }
        );
        let rtg_tx = host.tick(4_000);
        assert_eq!(rtg_tx.len(), 1);
        let rtg_sp = decode_spinel_frame(&rtg_tx[0]).unwrap();
        let rtg_mac = parse_frame(rtg_sp.payload).unwrap();
        let rtg_dec = decrypt_nwk_frame(rtg_mac.payload, &TEST_NWK_KEY, Some(COORD_IEEE)).unwrap();
        let (rtg_aps_hdr, rtg_aps_len) = ApsHeader::parse(&rtg_dec.payload).unwrap();
        assert_eq!(rtg_aps_hdr.cluster_id, Some(ZDO_MGMT_RTG_RSP));
        let rtg_rsp = MgmtRtgRsp::parse(&rtg_dec.payload[rtg_aps_len..]).unwrap();
        assert_eq!(rtg_rsp.tsn, 9);
        assert_eq!(rtg_rsp.status, ZDO_STATUS_SUCCESS);
        assert_eq!(rtg_rsp.routing_table_entries, 1);
        assert_eq!(rtg_rsp.entries[0].destination_addr, remote_short);
        assert_eq!(rtg_rsp.entries[0].next_hop_addr, relay_short);

        // 7. frame_pending set on indirect TX MAC DATA frame when more frames remain queued
        let sleepy_ieee = 0x0015_8D00_51EE_0099u64;
        let sleepy_short = 0x6001u16;
        host.permit_join(60, 5_000);
        let mut p1 = [0u8; MAX_PSDU_LEN];
        let p1_len = build_frame(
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
                seq_num: Some(10),
                dst_pan_id: Some(0x1A62),
                dst_addr: Addr::Short(sleepy_short),
                src_pan_id: None,
                src_addr: Addr::Short(COORDINATOR_SHORT_ADDR),
                aux_security: None,
                header_ies: &[],
                payload: b"frame1",
            },
            &mut p1,
        )
        .unwrap();
        host.enqueue_indirect_tx_at(sleepy_ieee, p1[..p1_len].to_vec(), 5_000);
        host.enqueue_indirect_tx_at(sleepy_ieee, p1[..p1_len].to_vec(), 5_010);

        let mut dr_psdu = [0u8; MAX_PSDU_LEN];
        let dr_len = build_frame(
            &FrameBuilder {
                fcf: FrameControl {
                    frame_type: FrameType::MacCommand,
                    security_enabled: false,
                    frame_pending: false,
                    ack_request: true,
                    pan_id_compression: true,
                    seq_num_suppression: false,
                    ie_present: false,
                    dst_addr_mode: AddrMode::Short,
                    frame_version: FrameVersion::Ieee2003,
                    src_addr_mode: AddrMode::Extended,
                },
                seq_num: Some(1),
                dst_pan_id: Some(0x1A62),
                dst_addr: Addr::Short(COORDINATOR_SHORT_ADDR),
                src_pan_id: None,
                src_addr: Addr::Extended(sleepy_ieee),
                aux_security: None,
                header_ies: &[],
                payload: &[MAC_CMD_DATA_REQUEST],
            },
            &mut dr_psdu,
        )
        .unwrap();
        let dr_sp_len = encode_spinel_frame(
            &SpinelFrame {
                header: SpinelHeader::new(Iid::Zigbee, 0),
                cmd: SpinelCmd::PropValueIs,
                prop: Some(SpinelProp::StreamRaw),
                payload: &dr_psdu[..dr_len],
            },
            &mut sp_buf,
        )
        .unwrap();
        // First poll: 1 more frame still queued -> frame_pending MUST be true with valid FCS!
        host.handle_spinel_rx(&sp_buf[..dr_sp_len], 6_000).unwrap();
        let poll1 = host.tick(6_000);
        let p1_sp = decode_spinel_frame(&poll1[0]).unwrap();
        let p1_mac = parse_frame(p1_sp.payload).expect("recomputed FCS must be valid");
        assert!(p1_mac.prefix.fcf.frame_pending);

        // Second poll: last frame -> frame_pending MUST be false!
        host.handle_spinel_rx(&sp_buf[..dr_sp_len], 7_000).unwrap();
        let poll2 = host.tick(7_000);
        let p2_sp = decode_spinel_frame(&poll2[0]).unwrap();
        let p2_mac = parse_frame(p2_sp.payload).expect("valid FCS");
        assert!(!p2_mac.prefix.fcf.frame_pending);
    }

    #[test]
    fn track3_single_pass_rx_meta_real_lqi_route_discovery_and_helpers() {
        let cfg = ZigbeeHostConfig::new(0x1A62, COORD_IEEE, TEST_NWK_KEY, 15);
        let mut host = ZigbeeHost::new(cfg);

        // 1. nwk_cipher() + seed_source_route() + is_in_registered_group()
        let _ = host.nwk_cipher();
        host.seed_source_route(0x4001, &[0x2001, 0x2002], 1_000);
        assert_eq!(
            host.source_routes().get_relays(0x4001),
            Some(&[0x2001, 0x2002][..])
        );
        assert!(!host.is_in_registered_group(0x4001));
        host.register_group(0x1001, [0x4001, 0x4002]);
        assert!(host.is_in_registered_group(0x4001));

        // 2. Single-pass handle_mac_psdu_rx_with_meta captures RxApsMeta + real LQI -> cost
        let ls_cmd = build_link_status_cmd(
            &[LinkStatusEntry {
                neighbor_addr: COORDINATOR_SHORT_ADDR,
                incoming_cost: 2,
                outgoing_cost: 1,
            }],
            true,
            true,
        );
        let ls_spinel = wrap_device_spinel_data(
            0x1A62,
            0x2001,
            0x0015_8D00_0000_2001,
            &TEST_NWK_KEY,
            1,
            NwkFrameType::Command,
            &ls_cmd,
        );
        let ls_psdu = decode_spinel_frame(&ls_spinel).unwrap().payload;
        let (ev, meta) = host
            .handle_mac_psdu_rx_with_meta(ls_psdu, Some(130), 2_000)
            .unwrap();
        assert_eq!(
            ev,
            HostEvent::NwkCommand {
                src_addr: 0x2001,
                cmd_id: NWK_CMD_LINK_STATUS,
            }
        );
        assert!(meta.is_none());
        let neigh = host.neighbors().get(0x2001).unwrap();
        assert_eq!(neigh.lqi, 130);
        assert_eq!(neigh.incoming_cost, 3); // 120..=159 => cost 3

        // ZCL ReportAttributes returns Some(RxApsMeta) with dst_endpoint & raw_zcl
        let zcl = build_zcl_report_attributes(
            9,
            &[AttributeReport {
                attr_id: ZCL_ATTR_ON_OFF,
                value: ZclValue::Bool(true),
            }],
        );
        let mut aps = ApsHeader::unicast_ha(11, 1, CLUSTER_ON_OFF, 0x33, true).encode();
        aps.extend_from_slice(&zcl);
        let zcl_spinel = wrap_device_spinel_data(
            0x1A62,
            0x2001,
            0x0015_8D00_0000_2001,
            &TEST_NWK_KEY,
            2,
            NwkFrameType::Data,
            &aps,
        );
        let zcl_psdu = decode_spinel_frame(&zcl_spinel).unwrap().payload;
        let (ev, meta) = host
            .handle_mac_psdu_rx_with_meta(zcl_psdu, Some(210), 3_000)
            .unwrap();
        assert!(matches!(ev, HostEvent::AttributeReports { .. }));
        let meta = meta.expect("ZCL AttributeReports must capture RxApsMeta");
        assert_eq!(meta.dst_endpoint, 11);
        assert_eq!(meta.group_id, 0);
        assert!(!meta.was_broadcast);
        assert_eq!(meta.raw_zcl, zcl);

        // 3. RouteDiscoveryTable suppresses duplicate/higher-cost Route Request and allows strictly lower cost
        let _ = host.tick(4_000); // drain ACK
        let rreq_hi = build_route_request_cmd(&RouteRequestCmd {
            options: 0,
            route_req_id: 7,
            dst_addr: COORDINATOR_SHORT_ADDR,
            path_cost: 5,
            dst_ieee: None,
        });
        let rreq1 = wrap_device_spinel_data(
            0x1A62,
            0x2001,
            0x0015_8D00_0000_2001,
            &TEST_NWK_KEY,
            3,
            NwkFrameType::Command,
            &rreq_hi,
        );
        host.handle_spinel_rx(&rreq1, 5_000).unwrap();
        assert_eq!(host.tick(5_000).len(), 1); // first seen -> Route Reply emitted

        // Same req_id, same cost within 10 s -> suppressed
        let rreq2 = wrap_device_spinel_data(
            0x1A62,
            0x2001,
            0x0015_8D00_0000_2001,
            &TEST_NWK_KEY,
            4,
            NwkFrameType::Command,
            &rreq_hi,
        );
        host.handle_spinel_rx(&rreq2, 6_000).unwrap();
        assert!(host.tick(6_000).is_empty());

        // Same req_id, strictly lower path_cost -> Route Reply emitted
        let rreq_lo = build_route_request_cmd(&RouteRequestCmd {
            options: 0,
            route_req_id: 7,
            dst_addr: COORDINATOR_SHORT_ADDR,
            path_cost: 2,
            dst_ieee: None,
        });
        let rreq3 = wrap_device_spinel_data(
            0x1A62,
            0x2001,
            0x0015_8D00_0000_2001,
            &TEST_NWK_KEY,
            5,
            NwkFrameType::Command,
            &rreq_lo,
        );
        host.handle_spinel_rx(&rreq3, 7_000).unwrap();
        assert_eq!(host.tick(7_000).len(), 1);

        // 4. Stale source route expires after 30 min during tick_link_status + deterministic ±1s jitter
        host.set_link_status_jitter_us(LINK_STATUS_JITTER_US);
        assert!(host.tick_link_status(10_000));
        // Still within 14 s -> never fires
        assert!(!host.tick_link_status(10_000 + LINK_STATUS_PERIOD_US - LINK_STATUS_JITTER_US - 1));
        // At 16 s -> guaranteed to fire
        assert!(host.tick_link_status(10_000 + LINK_STATUS_PERIOD_US + LINK_STATUS_JITTER_US));
        // Advance > 30 min -> source route seeded at t=1_000 expires
        assert!(host.tick_link_status(1_800_005_000));
        assert!(host.source_routes().get_relays(0x4001).is_none());
    }

    #[test]
    fn track3_aps_retry_pacing_source_route_failover_and_bounded_dup_table() {
        // 1. APS retry pacing: 2 due retries emit at most 1 per tick (gated by unicast_pacing_us)
        let mut shaper = StormShaper::new(StormShaperConfig::default());
        shaper.enqueue_unicast(
            0x5001,
            1,
            1,
            CLUSTER_ON_OFF,
            PROFILE_HA,
            build_zcl_on_off(1, OnOffCmd::On),
        );
        shaper.enqueue_unicast(
            0x5002,
            1,
            1,
            CLUSTER_ON_OFF,
            PROFILE_HA,
            build_zcl_on_off(2, OnOffCmd::On),
        );
        assert_eq!(shaper.tick(0).len(), 1);
        assert_eq!(shaper.tick(20_000).len(), 1);
        // Both are due at t = 2_000_000, but pacing emits at most 1 retry per tick
        assert_eq!(shaper.tick(2_000_000).len(), 1);
        assert!(shaper.tick(2_010_000).is_empty());
        assert_eq!(shaper.tick(2_020_000).len(), 1);

        // 2. APS retry >= 2 triggers source_routes.failover(dst_addr) in ZigbeeHost
        let cfg = ZigbeeHostConfig::new(0x1A62, COORD_IEEE, TEST_NWK_KEY, 15);
        let mut host = ZigbeeHost::new(cfg);
        host.seed_source_route(0x5100, &[0x2001], 0); // backup route
        host.seed_source_route(0x5100, &[0x2002], 1); // primary route
        assert_eq!(host.source_routes().get_relays(0x5100), Some(&[0x2002][..]));

        host.command_unicast_zcl(0x5100, 1, CLUSTER_ON_OFF, build_zcl_on_off(1, OnOffCmd::On));
        assert_eq!(host.tick(0).len(), 1); // initial TX (primary 0x2002)
        assert_eq!(host.tick(1_500_000).len(), 1); // retry #1 (still primary 0x2002)
        assert_eq!(host.source_routes().get_relays(0x5100), Some(&[0x2002][..]));
        assert_eq!(host.tick(3_000_000).len(), 1); // retry #2 -> fails over to backup 0x2001!
        assert_eq!(host.source_routes().get_relays(0x5100), Some(&[0x2001][..]));

        // 3. Bounded 64-entry ApsDupTable caps memory on overflow
        let mut dup = ApsDupTable::new(APS_DUP_TTL_US);
        for i in 0..80u8 {
            assert!(!dup.check_and_insert(0x6000, i, 1_000 + u64::from(i)));
        }
        assert_eq!(dup.len(), crate::aps_zcl::APS_DUP_CAP);
    }

    #[test]
    fn r2_track3_insertion_sort_and_zero_alloc_scanners_zdo_crypto() {
        // 1. insertion_sort_by_key stability and ordering
        let mut items = [(3u8, 'a'), (1, 'b'), (2, 'c'), (1, 'd'), (3, 'e')];
        crate::fxhash::insertion_sort_by_key(&mut items, |x| x.0);
        assert_eq!(items, [(1, 'b'), (1, 'd'), (2, 'c'), (3, 'a'), (3, 'e')]);

        // 2. SourceRouteCache::insert_slice preserves K <= 3 order and refresh
        let mut sr = SourceRouteCache::new();
        sr.insert_slice(0x1111, &[0xA001], 10);
        sr.insert_slice(0x1111, &[0xA002], 20);
        sr.insert_slice(0x1111, &[0xA003], 30);
        sr.insert_slice(0x1111, &[0xA004], 40);
        let all = sr.get_all(0x1111);
        assert_eq!(all.len(), MAX_SOURCE_ROUTES_PER_DEST);
        assert_eq!(all[0].relays.as_slice(), &[0xA004]);
        assert_eq!(all[1].relays.as_slice(), &[0xA003]);
        assert_eq!(all[2].relays.as_slice(), &[0xA002]);
        sr.insert_slice(0x1111, &[0xA002], 50);
        assert_eq!(sr.get_all(0x1111)[0].relays.as_slice(), &[0xA002]);

        // 3. Zero-alloc OnOff scanners (ReportAttributes & ReadAttributesResponse)
        let ra = build_zcl_report_attributes(
            9,
            &[
                AttributeReport {
                    attr_id: 0x0005,
                    value: ZclValue::CharString(b"lamp".to_vec()),
                },
                AttributeReport {
                    attr_id: ZCL_ATTR_ON_OFF,
                    value: ZclValue::Bool(true),
                },
                AttributeReport {
                    attr_id: 0x0010,
                    value: ZclValue::Uint16(1234),
                },
                AttributeReport {
                    attr_id: ZCL_ATTR_ON_OFF,
                    value: ZclValue::Bool(false),
                },
            ],
        );
        let mut seen = Vec::new();
        scan_zcl_report_on_off(&ra, |v| seen.push(v));
        assert_eq!(seen, vec![true, false]);

        let rr = build_zcl_read_attributes_response(
            10,
            &[
                ReadAttributeStatusRecord {
                    attr_id: 0x0001,
                    status: 0x86, // unsupported
                    value: None,
                },
                ReadAttributeStatusRecord {
                    attr_id: 0x0004,
                    status: ZCL_STATUS_SUCCESS,
                    value: ZclValue::OctetString(vec![1, 2, 3]).into(),
                },
                ReadAttributeStatusRecord {
                    attr_id: ZCL_ATTR_ON_OFF,
                    status: ZCL_STATUS_SUCCESS,
                    value: Some(ZclValue::Bool(true)),
                },
            ],
        );
        seen.clear();
        scan_zcl_read_attr_rsp_on_off(&rr, |v| seen.push(v));
        assert_eq!(seen, vec![true]);

        // 4. Batched HMAC-AES-MMO matches reference two-call AES-MMO on arbitrary key
        let custom_key = [
            0xDE, 0xAD, 0xBE, 0xEF, 0x01, 0x23, 0x45, 0x67, 0x89, 0xAB, 0xCD, 0xEF, 0xFE, 0xDC,
            0xBA, 0x98,
        ];
        for (tag, got) in [
            (
                0x00u8,
                crate::aps_zcl::derive_key_transport_key(&custom_key),
            ),
            (0x02u8, derive_key_load_key(&custom_key)),
            (0x03u8, derive_key_verify_hash(&custom_key)),
        ] {
            let mut inner = [0u8; 17];
            let mut outer = [0u8; 32];
            for i in 0..16 {
                inner[i] = custom_key[i] ^ 0x36;
                outer[i] = custom_key[i] ^ 0x5C;
            }
            inner[16] = tag;
            let ih = aes_mmo_hash(&inner);
            outer[16..32].copy_from_slice(&ih);
            assert_eq!(got, aes_mmo_hash(&outer));
        }

        // 5. ZCL Level / Color constants
        assert_eq!(CLUSTER_COLOR_CONTROL, 0x0300);
        assert_eq!(ZCL_CMD_LEVEL_MOVE_TO_LEVEL, 0x00);
        assert_eq!(ZCL_CMD_LEVEL_MOVE_TO_LEVEL_WITH_ON_OFF, 0x04);
        assert_eq!(ZCL_CMD_COLOR_MOVE_TO_HUE_AND_SATURATION, 0x06);
        assert_eq!(ZCL_CMD_COLOR_MOVE_TO_COLOR, 0x07);
        assert_eq!(ZCL_CMD_COLOR_MOVE_TO_COLOR_TEMPERATURE, 0x0A);

        // 6. Zero-alloc ZDO reply encoders & Match_Desc_req header parser
        assert_eq!(
            SimpleDescriptor::coordinator_ep1().encode().as_slice(),
            SimpleDescriptor::COORDINATOR_EP1_BYTES.as_slice()
        );

        let mut buf = [0u8; 64];
        let n =
            ActiveEpRsp::encode_slice_into(7, ZDO_STATUS_SUCCESS, 0x0000, &[1], &mut buf).unwrap();
        assert_eq!(
            &buf[..n],
            ActiveEpRsp {
                tsn: 7,
                status: ZDO_STATUS_SUCCESS,
                nwk_addr_of_interest: 0x0000,
                active_endpoints: vec![1],
            }
            .encode()
            .as_slice()
        );
        assert_eq!(
            ActiveEpRsp::encode_slice_into(7, ZDO_STATUS_SUCCESS, 0x0000, &[1], &mut buf[..5]),
            Err(ApsZclError::BufferTooSmall)
        );

        let n = AddrRsp::encode_basic_into(8, ZDO_STATUS_SUCCESS, COORD_IEEE, 0x0000, &mut buf)
            .unwrap();
        assert_eq!(
            &buf[..n],
            AddrRsp {
                tsn: 8,
                status: ZDO_STATUS_SUCCESS,
                ieee_addr: COORD_IEEE,
                nwk_addr: 0x0000,
                extended: None,
            }
            .encode()
            .as_slice()
        );

        let n = SimpleDescRsp::encode_into(
            9,
            ZDO_STATUS_SUCCESS,
            0x0000,
            &SimpleDescriptor::COORDINATOR_EP1_BYTES,
            &mut buf,
        )
        .unwrap();
        assert_eq!(
            &buf[..n],
            SimpleDescRsp {
                tsn: 9,
                status: ZDO_STATUS_SUCCESS,
                nwk_addr_of_interest: 0x0000,
                descriptor: Some(SimpleDescriptor::coordinator_ep1()),
            }
            .encode()
            .as_slice()
        );

        let lqi_entry = MgmtLqiNeighborEntry {
            extended_pan_id: COORD_IEEE,
            extended_addr: DEVICE_IEEE,
            network_addr: 0x1234,
            flags1: 0x25,
            flags2: 0x01,
            depth: 1,
            lqi: 240,
        };
        let n =
            MgmtLqiRsp::encode_entries_into(10, ZDO_STATUS_SUCCESS, 3, 0, &[lqi_entry], &mut buf)
                .unwrap();
        assert_eq!(
            &buf[..n],
            MgmtLqiRsp {
                tsn: 10,
                status: ZDO_STATUS_SUCCESS,
                neighbor_table_entries: 3,
                start_index: 0,
                entries: vec![lqi_entry],
            }
            .encode()
            .as_slice()
        );

        let rtg_entry = MgmtRtgEntry {
            destination_addr: 0x2345,
            status_and_flags: 0x00,
            next_hop_addr: 0x1234,
        };
        let n =
            MgmtRtgRsp::encode_entries_into(11, ZDO_STATUS_SUCCESS, 1, 0, &[rtg_entry], &mut buf)
                .unwrap();
        assert_eq!(
            &buf[..n],
            MgmtRtgRsp {
                tsn: 11,
                status: ZDO_STATUS_SUCCESS,
                routing_table_entries: 1,
                start_index: 0,
                entries: vec![rtg_entry],
            }
            .encode()
            .as_slice()
        );

        let match_req = MatchDescReq {
            tsn: 12,
            nwk_addr_of_interest: 0x0000,
            profile_id: PROFILE_HA,
            in_clusters: vec![CLUSTER_ON_OFF],
            out_clusters: vec![CLUSTER_LEVEL_CONTROL, CLUSTER_COLOR_CONTROL],
        }
        .encode();
        assert_eq!(
            parse_match_desc_req_header(&match_req).unwrap(),
            (12, 0x0000, PROFILE_HA)
        );
        assert_eq!(
            parse_match_desc_req_header(&match_req[..match_req.len() - 1]),
            Err(ApsZclError::TooShort)
        );
    }

    #[test]
    fn r2_track4_zdo_exempt_from_unicast_dedup_and_backpressure() {
        let cfg = StormShaperConfig {
            max_unicast_queue: 3,
            ..StormShaperConfig::default()
        };
        let mut shaper = StormShaper::new(cfg);

        // Two pipelined ZDO Simple_Desc_req to same device/cluster/ep=0 must NOT dedup.
        assert!(shaper.enqueue_unicast(
            0x2222,
            0,
            0,
            ZDO_SIMPLE_DESC_REQ,
            PROFILE_ZDO,
            build_simple_desc_req(1, 0x2222, 1).to_vec(),
        ));
        assert!(shaper.enqueue_unicast(
            0x2222,
            0,
            0,
            ZDO_SIMPLE_DESC_REQ,
            PROFILE_ZDO,
            build_simple_desc_req(2, 0x2222, 2).to_vec(),
        ));
        assert_eq!(shaper.queued_unicast_count(), 2);

        // Fill 3rd slot with an HA command.
        assert!(shaper.enqueue_unicast(
            0x3333,
            1,
            1,
            CLUSTER_ON_OFF,
            PROFILE_HA,
            build_zcl_on_off(3, OnOffCmd::On),
        ));
        assert_eq!(shaper.queued_unicast_count(), 3);

        // Queue full: new distinct unicast returns false without evicting oldest ZDO entry.
        assert!(!shaper.enqueue_unicast(
            0x4444,
            1,
            1,
            CLUSTER_ON_OFF,
            PROFILE_HA,
            build_zcl_on_off(4, OnOffCmd::Off),
        ));
        assert_eq!(shaper.queued_unicast_count(), 3);

        // Deduping existing HA entry in-place still returns true even when queue is full.
        assert!(shaper.enqueue_unicast(
            0x3333,
            1,
            1,
            CLUSTER_ON_OFF,
            PROFILE_HA,
            build_zcl_on_off(5, OnOffCmd::Off),
        ));
        assert_eq!(shaper.queued_unicast_count(), 3);

        // Drain confirms oldest ZDO ep=1 was NOT evicted and both ZDO requests are emitted.
        let t0 = shaper.tick(0);
        assert_eq!(t0.len(), 1);
        match &t0[0] {
            ScheduledTx::Unicast(u) => {
                assert_eq!(u.dst_ep, 0);
                assert_eq!(parse_simple_desc_req(&u.payload).unwrap(), (1, 0x2222, 1));
            }
            other => panic!("expected ZDO ep=1 unicast, got {other:?}"),
        }
        let t1 = shaper.tick(20_000);
        assert_eq!(t1.len(), 1);
        match &t1[0] {
            ScheduledTx::Unicast(u) => {
                assert_eq!(u.dst_ep, 0);
                assert_eq!(parse_simple_desc_req(&u.payload).unwrap(), (2, 0x2222, 2));
            }
            other => panic!("expected ZDO ep=2 unicast, got {other:?}"),
        }
    }

    #[test]
    fn r2_track4_broadcast_coalesces_link_status_and_mtorr_not_targeted_rreq() {
        let cfg = StormShaperConfig {
            max_broadcast_queue: 3,
            ..StormShaperConfig::default()
        };
        let mut shaper = StormShaper::new(cfg);

        // Position 0: Link Status v1
        assert!(shaper.enqueue_broadcast(BroadcastTx {
            dst_addr: 0xFFFC,
            is_nwk_command: true,
            radius: 1,
            payload: build_link_status_cmd(&[], true, true),
        }));
        // Position 1: MTORR id=1
        assert!(shaper.enqueue_broadcast(BroadcastTx {
            dst_addr: 0xFFFC,
            is_nwk_command: true,
            radius: 30,
            payload: build_mtorr_cmd(1, true),
        }));
        // Position 2: Targeted unicast Route Request (many_to_one == 0)
        let rreq1 = build_route_request_cmd(&RouteRequestCmd {
            options: 0x00,
            route_req_id: 10,
            dst_addr: 0x1234,
            path_cost: 0,
            dst_ieee: None,
        });
        assert!(shaper.enqueue_broadcast(BroadcastTx {
            dst_addr: 0xFFFC,
            is_nwk_command: true,
            radius: 30,
            payload: rreq1.clone(),
        }));
        assert_eq!(shaper.queued_broadcast_count(), 3);

        // At capacity: duplicate Link Status and MTORR replace in-place & return true!
        let ls2 = build_link_status_cmd(
            &[LinkStatusEntry {
                neighbor_addr: 0x1001,
                incoming_cost: 1,
                outgoing_cost: 1,
            }],
            true,
            true,
        );
        assert!(shaper.enqueue_broadcast(BroadcastTx {
            dst_addr: 0xFFFC,
            is_nwk_command: true,
            radius: 1,
            payload: ls2.clone(),
        }));
        let mtorr2 = build_mtorr_cmd(2, true);
        assert!(shaper.enqueue_broadcast(BroadcastTx {
            dst_addr: 0xFFFC,
            is_nwk_command: true,
            radius: 30,
            payload: mtorr2.clone(),
        }));
        assert_eq!(shaper.queued_broadcast_count(), 3);

        // Targeted Route Request (many_to_one == 0) must NOT coalesce -> rejected at capacity.
        let rreq2 = build_route_request_cmd(&RouteRequestCmd {
            options: 0x00,
            route_req_id: 11,
            dst_addr: 0x5678,
            path_cost: 0,
            dst_ieee: None,
        });
        assert!(!shaper.enqueue_broadcast(BroadcastTx {
            dst_addr: 0xFFFC,
            is_nwk_command: true,
            radius: 30,
            payload: rreq2,
        }));

        // Verify queue order preserved: [ls2, mtorr2, rreq1].
        let b0 = shaper.tick(0);
        assert_eq!(b0.len(), 1);
        assert!(matches!(&b0[0], ScheduledTx::Broadcast(b) if b.payload == ls2));
        let b1 = shaper.tick(500_000);
        assert_eq!(b1.len(), 1);
        assert!(matches!(&b1[0], ScheduledTx::Broadcast(b) if b.payload == mtorr2));
        let b2 = shaper.tick(2_000_000);
        assert_eq!(b2.len(), 1);
        assert!(matches!(&b2[0], ScheduledTx::Broadcast(b) if b.payload == rreq1));
    }

    #[test]
    fn r2_track4_full_group_level_and_color_coalescing() {
        let cfg = ZigbeeHostConfig::new(0x1A62, COORD_IEEE, TEST_NWK_KEY, 15);
        let mut host = ZigbeeHost::new(cfg);
        host.register_group(0x2001, [0x3001, 0x3002, 0x3003]);

        // Seed cached state as ON so MoveToLevelWithOnOff(level=0) must invalidate it.
        host.update_light_state_at(0x3001, true, 0);
        host.update_light_state_at(0x3002, true, 0);
        host.update_light_state_at(0x3003, true, 0);

        let level_zero = CoalescedZclCmd {
            cluster_id: CLUSTER_LEVEL_CONTROL,
            cmd_id: ZCL_CMD_LEVEL_MOVE_TO_LEVEL_WITH_ON_OFF,
            payload: [0, 10, 0, 0, 0, 0, 0, 0],
            payload_len: 3,
        };

        // 1. Partial group (2 of 3) must NOT coalesce into a groupcast.
        assert!(host.command_light_zcl(0x3001, 1, level_zero, 1_000));
        assert!(host.command_light_zcl(0x3002, 1, level_zero, 2_000));
        // Cached ON state was invalidated for 0x3001/0x3002, untouched for 0x3003.
        let frames_partial = host.tick(120_000);
        assert_eq!(host.shaper_stats().coalesced_groupcasts, 0);
        assert_eq!(frames_partial.len(), 1); // 1st paced unicast
        let frames_partial2 = host.tick(140_000);
        assert_eq!(frames_partial2.len(), 1); // 2nd paced unicast

        // 2. Full group (3 of 3) with exact same Color command coalesces into 1 APS Groupcast.
        let color_ct = CoalescedZclCmd {
            cluster_id: CLUSTER_COLOR_CONTROL,
            cmd_id: ZCL_CMD_COLOR_MOVE_TO_COLOR_TEMPERATURE,
            payload: [0xFA, 0x00, 0x05, 0x00, 0, 0, 0, 0],
            payload_len: 4,
        };
        assert!(host.command_light_zcl(0x3001, 1, color_ct, 200_000));
        assert!(host.command_light_zcl(0x3002, 1, color_ct, 205_000));
        assert!(host.command_light_zcl(0x3003, 1, color_ct, 210_000));
        let gc_frames = host.tick(310_000);
        assert_eq!(host.shaper_stats().coalesced_groupcasts, 1);
        assert_eq!(gc_frames.len(), 1);

        let sp = decode_spinel_frame(&gc_frames[0]).unwrap();
        let mac = parse_frame(sp.payload).unwrap();
        let nwk = decrypt_nwk_frame(mac.payload, &TEST_NWK_KEY, None).unwrap();
        let (aps, aps_len) = ApsHeader::parse(&nwk.payload).unwrap();
        assert_eq!(aps.delivery_mode, ApsDeliveryMode::Group);
        assert_eq!(aps.group_id, Some(0x2001));
        assert_eq!(aps.cluster_id, Some(CLUSTER_COLOR_CONTROL));
        let (zcl_hdr, zcl_len) = ZclHeader::parse(&nwk.payload[aps_len..]).unwrap();
        assert!(zcl_hdr.disable_default_response);
        assert_eq!(zcl_hdr.cmd_id, ZCL_CMD_COLOR_MOVE_TO_COLOR_TEMPERATURE);
        assert_eq!(&nwk.payload[aps_len + zcl_len..], &[0xFA, 0x00, 0x05, 0x00]);
    }

    #[test]
    fn r2_track4_devices_record_fc_zero_established_next_hop_raw_rx_and_helpers() {
        let mut cfg = ZigbeeHostConfig::new(0x1A62, COORD_IEEE, TEST_NWK_KEY, 15);
        cfg.compact_unicast_nonce = true;
        let mut host = ZigbeeHost::new(cfg);

        assert!(!host.take_addr_table_dirty());
        assert!(!host.is_established_next_hop(0x4001));

        // 1. First NWK frame with fc == 0 must be accepted; repeated fc == 0 must be rejected.
        let zcl_rep = build_zcl_report_attributes(
            1,
            &[AttributeReport {
                attr_id: ZCL_ATTR_ON_OFF,
                value: ZclValue::Bool(true),
            }],
        );
        let mut aps_rep = ApsHeader::unicast_ha(1, 1, CLUSTER_ON_OFF, 10, false).encode();
        aps_rep.extend_from_slice(&zcl_rep);
        let rx0 = wrap_device_spinel_data(
            0x1A62,
            0x4001,
            DEVICE_IEEE,
            &TEST_NWK_KEY,
            0,
            NwkFrameType::Data,
            &aps_rep,
        );
        let psdu0 = decode_spinel_frame(&rx0).unwrap().payload;
        let (ev0, meta0) = host
            .handle_mac_psdu_rx_raw(psdu0, Some(220), 1_000)
            .unwrap();
        // Raw RX returns ZclFrame (no Vec<AttributeReport>) and empty meta.raw_zcl (no double alloc),
        // while updating StormShaper On/Off state via zero-alloc scanner!
        assert!(matches!(
            ev0,
            HostEvent::ZclFrame {
                src_addr: 0x4001,
                src_ep: 1,
                cluster_id: CLUSTER_ON_OFF,
                ref payload
            } if payload == &zcl_rep
        ));
        let meta0 = meta0.expect("raw RX captures RxApsMeta");
        assert!(meta0.raw_zcl.is_empty());
        assert_eq!(host.ieee_to_short(DEVICE_IEEE), Some(0x4001));
        assert!(host.take_addr_table_dirty());
        assert!(!host.take_addr_table_dirty());
        // Not yet established until coordinator has also sent an extended_nonce frame to 0x4001.
        assert!(!host.is_established_next_hop(0x4001));
        // State was updated to true -> commanding ON is deduplicated!
        assert!(!host.command_light_on_off(0x4001, true, 2_000));
        // Commanding OFF emits a first extended_nonce unicast, establishing the next hop!
        assert!(host.command_light_on_off(0x4001, false, 2_500));
        assert_eq!(host.tick(2_500).len(), 1);
        assert!(host.is_established_next_hop(0x4001));

        // Repeated NWK fc == 0 rejected as ReplayDetected!
        assert_eq!(
            host.handle_mac_psdu_rx_raw(psdu0, Some(220), 3_000),
            Err(HostError::Nwk(NwkError::ReplayDetected))
        );

        // 2. Snapshot roundtrip from consolidated devices map preserves binding & counters.
        //    (With incoming_nwk_fc == 0, restored host has DEV_FLAG_SENT_EXT_NONCE set via
        //    persisted short_addr, and becomes established once a frame with fc >= 1 is seen.)
        let snap = host.export_snapshot();
        assert_eq!(snap.devices.len(), 1);
        assert_eq!(snap.devices[0].ieee_addr, DEVICE_IEEE);
        assert_eq!(snap.devices[0].short_addr, 0x4001);
        let mut snap_fc1 = snap;
        snap_fc1.devices[0].incoming_nwk_fc = 1;
        let mut restored =
            ZigbeeHost::new(ZigbeeHostConfig::new(0x1A62, COORD_IEEE, TEST_NWK_KEY, 15));
        restored.restore_snapshot(&snap_fc1);
        assert!(restored.is_established_next_hop(0x4001));

        // 3. NCP-facing broadcast/permit-join helpers work cleanly.
        assert!(host.enqueue_permit_join_broadcast(60, 4_000));
        assert!(host.is_permit_join_open(4_000));
        assert!(host.enqueue_aps_broadcast(0xFFFD, 30, vec![0x00, 0x01]));
        let tx = host.tick(4_000);
        assert_eq!(tx.len(), 1);
    }

    #[test]
    fn review1_skip_zcl_value_long_string_struct_and_bool_sentinel_0xff() {
        // (a) ReportAttributes: LongCharString (0x44) + Struct (0x4C with nested Array 0x48,
        //     UTCTime 0xE2, 128-bit key 0xF1, NoData 0x00, invalid LongOctetString 0x43)
        //     followed by OnOff = 0xFF (invalid sentinel, ignored) and OnOff = 0x01 (true).
        let mut report = vec![
            0x18, // Global, server->client, disable_default_response
            0x01, // TSN
            ZCL_CMD_REPORT_ATTRIBUTES,
            // Attr 0x0001: LongCharString (0x44), len = 4 ("test")
            0x01,
            0x00,
            0x44,
            0x04,
            0x00,
            b't',
            b'e',
            b's',
            b't',
            // Attr 0x0002: Struct (0x4C), count = 5
            0x02,
            0x00,
            0x4C,
            0x05,
            0x00,
            //   elem 0: UTCTime (0xE2) = 4 bytes
            0xE2,
            1,
            2,
            3,
            4,
            //   elem 1: Array (0x48) of uint16 (0x21), count = 2
            0x48,
            0x21,
            0x02,
            0x00,
            0xAA,
            0xBB,
            0xCC,
            0xDD,
            //   elem 2: NoData (0x00) = 0 bytes
            0x00,
            //   elem 3: LongOctetString (0x43) invalid sentinel (0xFFFF => 0 bytes)
            0x43,
            0xFF,
            0xFF,
            //   elem 4: 128-bit SecurityKey (0xF1) = 16 bytes
            0xF1,
            0,
            1,
            2,
            3,
            4,
            5,
            6,
            7,
            8,
            9,
            10,
            11,
            12,
            13,
            14,
            15,
            // Attr 0x0000 (OnOff): Bool (0x10) = 0xFF (ZCL invalid sentinel -> MUST be ignored!)
            0x00,
            0x00,
            ZCL_TYPE_BOOL,
            0xFF,
            // Attr 0x0000 (OnOff): Bool (0x10) = 0x01 (true)
            0x00,
            0x00,
            ZCL_TYPE_BOOL,
            0x01,
            // Attr 0x0000 (OnOff): Bool (0x10) = 0x00 (false)
            0x00,
            0x00,
            ZCL_TYPE_BOOL,
            0x00,
        ];
        let mut seen = Vec::new();
        scan_zcl_report_on_off(&report, |v| seen.push(v));
        assert_eq!(seen, vec![true, false]);

        // (b) ReadAttributesResponse with LongCharString + Struct + 0xFF sentinel + valid OnOff.
        let mut read_rsp = vec![
            0x18,
            0x02,
            ZCL_CMD_READ_ATTRIBUTES_RESPONSE,
            // Attr 0x0001: status=SUCCESS, LongCharString (0x44), len=2 ("ok")
            0x01,
            0x00,
            ZCL_STATUS_SUCCESS,
            0x44,
            0x02,
            0x00,
            b'o',
            b'k',
            // Attr 0x0002: status=SUCCESS, Struct (0x4C), count=1 (DoubleFloat 0x3A = 8 bytes)
            0x02,
            0x00,
            ZCL_STATUS_SUCCESS,
            0x4C,
            0x01,
            0x00,
            0x3A,
            0,
            1,
            2,
            3,
            4,
            5,
            6,
            7,
            // Attr 0x0000: status=SUCCESS, Bool = 0xFF (ignored)
            0x00,
            0x00,
            ZCL_STATUS_SUCCESS,
            ZCL_TYPE_BOOL,
            0xFF,
            // Attr 0x0000: status=SUCCESS, Bool = 0x01 (true)
            0x00,
            0x00,
            ZCL_STATUS_SUCCESS,
            ZCL_TYPE_BOOL,
            0x01,
        ];
        let mut rsp_seen = Vec::new();
        scan_zcl_read_attr_rsp_on_off(&read_rsp, |v| rsp_seen.push(v));
        assert_eq!(rsp_seen, vec![true]);

        // Ensure non-0x00/0x01 sentinel (e.g. 0x02) is also ignored without dropping trailing record.
        report.extend_from_slice(&[
            0x00,
            0x00,
            ZCL_TYPE_BOOL,
            0x02,
            0x00,
            0x00,
            ZCL_TYPE_BOOL,
            0x01,
        ]);
        seen.clear();
        scan_zcl_report_on_off(&report, |v| seen.push(v));
        assert_eq!(seen, vec![true, false, true]);
        read_rsp.clear();
    }

    #[test]
    fn review1_pre_decrypt_echo_drop_link_status_ext_nonce_and_tick_with() {
        let mut cfg = ZigbeeHostConfig::new(0x1A62, COORD_IEEE, TEST_NWK_KEY, 15);
        cfg.compact_unicast_nonce = true;
        let mut host = ZigbeeHost::new(cfg);

        // 1. Pre-decrypt drop of echoed coordinator broadcast: NWK FCF has security=1 (bit 9)
        //    and nwk_src == 0x0000, with intentionally garbage ciphertext/MIC that would fail
        //    AES-CCM* if decryption were attempted!
        let fake_echo_nwk = [
            0x00, 0x02, // NWK FCF: security = 1 (bit 9)
            0xFC, 0xFF, // nwk_dst = 0xFFFC
            0x00, 0x00, // nwk_src = 0x0000 (coordinator!)
            0x1D, // radius
            0x05, // seq
            0xDE, 0xAD, 0xBE, 0xEF, // garbage aux/ciphertext/MIC
        ];
        let mac_builder = FrameBuilder {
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
            dst_pan_id: Some(0x1A62),
            dst_addr: Addr::Short(0xFFFF),
            src_pan_id: None,
            src_addr: Addr::Short(0x2222),
            aux_security: None,
            header_ies: &[],
            payload: &fake_echo_nwk,
        };
        let mut psdu = [0u8; MAX_PSDU_LEN];
        let psdu_len = build_frame(&mac_builder, &mut psdu).unwrap();
        let (ev, meta) = host
            .handle_mac_psdu_rx_raw(&psdu[..psdu_len], Some(200), 1_000)
            .unwrap();
        assert_eq!(ev, HostEvent::IgnoredMacFrame(FrameType::Data));
        assert!(meta.is_none());

        // 2. Link Status from router 0x2222 reporting 0x0000 with outgoing_cost > 0 establishes
        //    both DEV_FLAG_HAS_NWK_FC and DEV_FLAG_SENT_EXT_NONCE.
        let ls_payload = build_link_status_cmd(
            &[LinkStatusEntry {
                neighbor_addr: COORDINATOR_SHORT_ADDR,
                incoming_cost: 1,
                outgoing_cost: 2,
            }],
            true,
            true,
        );
        let ls_rx = wrap_device_spinel_data(
            0x1A62,
            0x2222,
            DEVICE_IEEE,
            &TEST_NWK_KEY,
            1,
            NwkFrameType::Command,
            &ls_payload,
        );
        host.handle_spinel_rx(&ls_rx, 2_000).unwrap();
        assert!(host.is_established_next_hop(0x2222));

        // TrustCenterRejoin via router clears DEV_FLAG_SENT_EXT_NONCE!
        host.permit_join(60, 3_000);
        host.handle_update_device(
            0x3333,
            UpdateDeviceCommand {
                device_ieee: DEVICE_IEEE,
                device_short: 0x2222,
                status: UpdateDeviceStatus::TrustCenterRejoin,
            },
            3_000,
        )
        .unwrap();
        assert!(!host.is_established_next_hop(0x2222));

        // 3. tick_with emits scheduled frames without allocating Vec<Vec<u8>>.
        host.register_group(0x1001, [0x4001, 0x4002]);
        host.command_light_on_off(0x4001, true, 10_000);
        host.command_light_on_off(0x4002, true, 10_000);
        let mut emitted = Vec::new();
        host.tick_with(120_000, |frame| emitted.push(frame.to_vec()));
        // 1 immediate_tx (Tunnel-Data from TrustCenterRejoin) + 1 coalesced Groupcast
        assert_eq!(emitted.len(), 2);
        let sp = decode_spinel_frame(&emitted[1]).unwrap();
        assert_eq!(sp.header.iid, Iid::Zigbee);
        assert_eq!(sp.prop, Some(SpinelProp::StreamRaw));
    }

    #[test]
    fn review2_rx_fc_dirty_unified_aps_counter_mfr_zcl_guard_and_tclk_reboot_uniqueness() {
        // 1. rx_fc_dirty: triggers on NWK FC % 64 == 0 and on any incoming APS FC advance.
        let mut cfg = ZigbeeHostConfig::new(0x1A62, COORD_IEEE, TEST_NWK_KEY, 15);
        cfg.tclk_rng_seed = Some([0x5Au8; 32]);
        let mut host = ZigbeeHost::new(cfg);
        assert!(!host.take_rx_fc_dirty());

        let zcl_rep = build_zcl_report_attributes(
            1,
            &[AttributeReport {
                attr_id: ZCL_ATTR_ON_OFF,
                value: ZclValue::Bool(true),
            }],
        );
        let mut aps_data = ApsHeader::unicast_ha(1, 1, CLUSTER_ON_OFF, 1, false).encode();
        aps_data.extend_from_slice(&zcl_rep);

        // NWK FC = 1 -> not a multiple of 64 -> rx_fc_dirty stays false.
        let rx1 = wrap_device_spinel_data(
            0x1A62,
            0x5555,
            DEVICE_IEEE,
            &TEST_NWK_KEY,
            1,
            NwkFrameType::Data,
            &aps_data,
        );
        host.handle_spinel_rx(&rx1, 1_000).unwrap();
        assert!(!host.take_rx_fc_dirty());

        // NWK FC = 63 -> still false.
        let rx63 = wrap_device_spinel_data(
            0x1A62,
            0x5555,
            DEVICE_IEEE,
            &TEST_NWK_KEY,
            63,
            NwkFrameType::Data,
            &aps_data,
        );
        host.handle_spinel_rx(&rx63, 2_000).unwrap();
        assert!(!host.take_rx_fc_dirty());

        // NWK FC = 64 ((64 & 0x3F) == 0) -> rx_fc_dirty becomes true, then clears.
        let rx64 = wrap_device_spinel_data(
            0x1A62,
            0x5555,
            DEVICE_IEEE,
            &TEST_NWK_KEY,
            64,
            NwkFrameType::Data,
            &aps_data,
        );
        host.handle_spinel_rx(&rx64, 3_000).unwrap();
        assert!(host.take_rx_fc_dirty());
        assert!(!host.take_rx_fc_dirty());

        // Incoming APS-secured Request-Key (NWK FC = 65, not multiple of 64, APS FC = 1)
        // -> APS FC advance sets rx_fc_dirty = true immediately!
        let req_cmd = RequestKeyCommand::trust_center_link_key();
        let req_aps = encrypt_aps_cmd_for_test(
            2,
            1,
            DEVICE_IEEE,
            true,
            &ZIGBEE_ALLIANCE_09_KEY,
            &req_cmd.encode(),
        );
        let rx_aps = wrap_device_spinel_data(
            0x1A62,
            0x5555,
            DEVICE_IEEE,
            &TEST_NWK_KEY,
            65,
            NwkFrameType::Data,
            &req_aps,
        );
        host.handle_spinel_rx(&rx_aps, 4_000).unwrap();
        assert!(host.take_rx_fc_dirty());
        assert!(!host.take_rx_fc_dirty());

        // Capture generated TCLK from host 1 (initial_aps_frame_counter = 1).
        let tx1 = host.tick(4_000);
        assert_eq!(tx1.len(), 1);
        let mac1 = parse_frame(decode_spinel_frame(&tx1[0]).unwrap().payload).unwrap();
        let dec1 = decrypt_nwk_frame(mac1.payload, &TEST_NWK_KEY, None).unwrap();
        let (_, _, tk1) =
            parse_transport_link_key_aps(&dec1.payload, &ZIGBEE_ALLIANCE_09_KEY, Some(COORD_IEEE))
                .unwrap();

        // 2. Unified APS counter: alloc_aps_counter() advances monotonically.
        let c0 = host.alloc_aps_counter();
        let c1 = host.alloc_aps_counter();
        assert_eq!(c1, c0.wrapping_add(1));

        // 3. Mfr-specific ZCL guard: manufacturer_code.is_some() must be ignored by OnOff scanners.
        let mfr_report = [
            0x1C, // Global(0) | MfrSpecific(1<<2) | ServerToClient(1<<3) | DisableDefaultRsp(1<<4)
            0x5F,
            0x11, // manufacturer code 0x115F (Xiaomi/Aqara)
            0x01, // TSN
            ZCL_CMD_REPORT_ATTRIBUTES,
            0x00,
            0x00,
            ZCL_TYPE_BOOL,
            0x01,
        ];
        let mut seen = Vec::new();
        scan_zcl_report_on_off(&mfr_report, |v| seen.push(v));
        assert!(seen.is_empty());

        let mfr_read_rsp = [
            0x1C, // Global | MfrSpecific | ServerToClient | DisableDefaultRsp
            0x5F,
            0x11, // manufacturer code
            0x02, // TSN
            ZCL_CMD_READ_ATTRIBUTES_RESPONSE,
            0x00,
            0x00,
            ZCL_STATUS_SUCCESS,
            ZCL_TYPE_BOOL,
            0x01,
        ];
        scan_zcl_read_attr_rsp_on_off(&mfr_read_rsp, |v| seen.push(v));
        assert!(seen.is_empty());

        // 4. TCLK reboot uniqueness: same seed + same device + tclk_rng_counter=0,
        //    but post-reboot aps_frame_counter (+SNAPSHOT_FC_SAFETY_JUMP) yields a distinct TCLK.
        let mut cfg2 = ZigbeeHostConfig::new(0x1A62, COORD_IEEE, TEST_NWK_KEY, 15);
        cfg2.tclk_rng_seed = Some([0x5Au8; 32]);
        cfg2.initial_aps_frame_counter = 1 + SNAPSHOT_FC_SAFETY_JUMP;
        let mut host2 = ZigbeeHost::new(cfg2);
        host2.handle_spinel_rx(&rx_aps, 4_000).unwrap();
        let tx2 = host2.tick(4_000);
        assert_eq!(tx2.len(), 1);
        let mac2 = parse_frame(decode_spinel_frame(&tx2[0]).unwrap().payload).unwrap();
        let dec2 = decrypt_nwk_frame(mac2.payload, &TEST_NWK_KEY, None).unwrap();
        let (_, _, tk2) =
            parse_transport_link_key_aps(&dec2.payload, &ZIGBEE_ALLIANCE_09_KEY, Some(COORD_IEEE))
                .unwrap();
        assert_ne!(tk1.link_key, tk2.link_key);
    }
}
