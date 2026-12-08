//! Non-volatile storage (`NvStore`) abstraction for Zigbee coordinator persistence
//! (Zigbee PRO `05-3474-23` §3.5 / §4.4 & BDB `13-0402` §7.1).
//!
//! Designed for `#![no_std]` + `alloc` targets so both ESP32-S3 NVS flash partitions and
//! host-side file/database backends can persist PAN ID, extended PAN ID, network key,
//! outgoing NWK/APS frame counters, Trust Center link keys, and device/neighbor tables
//! across reboots.

use alloc::collections::BTreeMap;
use alloc::string::{String, ToString};
use alloc::vec;
use alloc::vec::Vec;
use core::fmt;

use subtle::ConstantTimeEq;
use zeroize::{Zeroize, Zeroizing};

/// Magic header for versioned [`CoordinatorSnapshot`] TLV blobs (`"ZBHS"`).
pub const SNAPSHOT_MAGIC: [u8; 4] = *b"ZBHS";
/// Current [`CoordinatorSnapshot`] binary TLV schema version (`2`).
///
/// Version 2 requires a trailing `TAG_CRC32` TLV over the entire preceding header+payload.
/// Version 1 snapshots remain accepted by [`decode_snapshot`] for backward compatibility with
/// existing NVS partitions.
///
/// Extended per-device metadata (`has_nwk_fc`, `has_aps_fc`, `is_end_device`,
/// `rx_on_when_idle`, `end_device_timeout_idx`) is appended as backward-compatible trailing
/// bytes inside `TAG_DEVICE_ENTRY` (21/37 bytes vs legacy 19/35 bytes).
pub const SNAPSHOT_VERSION: u16 = 2;

const SNAPSHOT_HEADER_LEN: usize = 10; // magic(4) + version(2) + payload_len(4)
const TLV_HEADER_LEN: usize = 3; // tag(1) + len(2)

const TAG_PAN_ID: u8 = 0x01;
const TAG_EXTENDED_PAN_ID: u8 = 0x02;
const TAG_EXT_ADDR: u8 = 0x03;
const TAG_CHANNEL: u8 = 0x04;
const TAG_NWK_UPDATE_ID: u8 = 0x05;
const TAG_NWK_KEY: u8 = 0x06;
const TAG_NWK_KEY_SEQ: u8 = 0x07;
const TAG_OUTGOING_NWK_FC: u8 = 0x08;
const TAG_TC_LINK_KEY: u8 = 0x09;
const TAG_OUTGOING_APS_FC: u8 = 0x0A;
const TAG_DEVICE_ENTRY: u8 = 0x10;
const TAG_GP_KEY: u8 = 0x11;
const TAG_GP_REPLAY: u8 = 0x12;
const TAG_CRC32: u8 = 0xFE;

/// Maximum number of device entries decoded from a [`CoordinatorSnapshot`].
pub const MAX_SNAPSHOT_DEVICES: usize = crate::host::MAX_DEVICES;
/// Maximum number of Green Power key entries decoded from a [`CoordinatorSnapshot`].
pub const MAX_SNAPSHOT_GP_KEYS: usize = 32;
/// Maximum number of Green Power replay counter entries decoded from a [`CoordinatorSnapshot`].
pub const MAX_SNAPSHOT_GP_REPLAY: usize = 32;

/// Compute IEEE 802.3 CRC-32 (`0xEDB88320` reflected polynomial).
fn crc32_ieee(data: &[u8]) -> u32 {
    let mut crc = 0xFFFF_FFFFu32;
    for &b in data {
        crc ^= u32::from(b);
        for _ in 0..8 {
            let mask = (crc & 1).wrapping_neg();
            crc = (crc >> 1) ^ (0xEDB8_8320 & mask);
        }
    }
    !crc
}

/// Errors returned by [`NvStore`] operations.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum NvError {
    /// Key does not exist in non-volatile storage.
    NotFound,
    /// Caller-supplied output buffer is smaller than the stored value.
    BufferTooSmall {
        /// Exact byte length of the stored value.
        needed: usize,
        /// Capacity of the caller-supplied output slice.
        available: usize,
    },
    /// Key is empty or invalid for the underlying backend.
    InvalidKey,
    /// Underlying flash partition or quota is exhausted.
    StorageFull,
    /// Generic backend I/O or integrity error.
    BackendError,
}

impl fmt::Display for NvError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::NotFound => f.write_str("NV key not found"),
            Self::BufferTooSmall { needed, available } => write!(
                f,
                "NV buffer too small: needed {needed} bytes, available {available}"
            ),
            Self::InvalidKey => f.write_str("invalid NV key"),
            Self::StorageFull => f.write_str("NV storage full"),
            Self::BackendError => f.write_str("NV storage backend error"),
        }
    }
}

impl core::error::Error for NvError {}

/// `#![no_std]` key-value non-volatile storage trait for ESP32-S3 NVS and host backends.
pub trait NvStore {
    /// Read the value for `key` into `out`, returning the number of bytes written.
    ///
    /// Returns [`NvError::NotFound`] if `key` is absent, or [`NvError::BufferTooSmall`]
    /// if `out.len()` is smaller than the stored value.
    fn read(&self, key: &str, out: &mut [u8]) -> Result<usize, NvError>;

    /// Write (insert or overwrite) `value` under `key`.
    fn write(&mut self, key: &str, value: &[u8]) -> Result<(), NvError>;

    /// Delete `key` if present. Returns `Ok(true)` if a value was removed, `Ok(false)` if absent.
    fn delete(&mut self, key: &str) -> Result<bool, NvError>;

    /// Return the stored byte length of `key`, or `Ok(None)` if absent.
    fn len(&self, key: &str) -> Result<Option<usize>, NvError>;

    /// Return `true` if `key` is absent or has length `0`.
    fn is_empty(&self, key: &str) -> Result<bool, NvError> {
        Ok(self.len(key)?.unwrap_or(0) == 0)
    }

    /// Convenience helper that allocates a `Vec<u8>` sized to the stored value and reads it.
    fn read_vec(&self, key: &str) -> Result<Vec<u8>, NvError> {
        let Some(size) = self.len(key)? else {
            return Err(NvError::NotFound);
        };
        let mut buf = vec![0u8; size];
        let written = self.read(key, &mut buf)?;
        buf.truncate(written);
        Ok(buf)
    }
}

/// Deterministic in-memory [`NvStore`] backed by [`BTreeMap`] for tests and virtual simulations.
#[derive(Clone, Default, PartialEq, Eq)]
pub struct MemNvStore {
    entries: BTreeMap<String, Vec<u8>>,
}

impl fmt::Debug for MemNvStore {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("MemNvStore")
            .field("entry_count", &self.entries.len())
            .finish_non_exhaustive()
    }
}

impl Drop for MemNvStore {
    fn drop(&mut self) {
        for val in self.entries.values_mut() {
            val.zeroize();
        }
    }
}

impl MemNvStore {
    /// Create an empty in-memory NV store.
    pub fn new() -> Self {
        Self::default()
    }

    /// Return the number of stored keys.
    pub fn entry_count(&self) -> usize {
        self.entries.len()
    }

    /// Remove all stored entries, zeroizing their value buffers first.
    pub fn clear(&mut self) {
        for val in self.entries.values_mut() {
            val.zeroize();
        }
        self.entries.clear();
    }
}

impl NvStore for MemNvStore {
    fn read(&self, key: &str, out: &mut [u8]) -> Result<usize, NvError> {
        if key.is_empty() {
            return Err(NvError::InvalidKey);
        }
        let Some(val) = self.entries.get(key) else {
            return Err(NvError::NotFound);
        };
        if out.len() < val.len() {
            return Err(NvError::BufferTooSmall {
                needed: val.len(),
                available: out.len(),
            });
        }
        out[..val.len()].copy_from_slice(val);
        Ok(val.len())
    }

    fn write(&mut self, key: &str, value: &[u8]) -> Result<(), NvError> {
        if key.is_empty() {
            return Err(NvError::InvalidKey);
        }
        if let Some(mut old) = self.entries.insert(key.to_string(), value.to_vec()) {
            old.zeroize();
        }
        Ok(())
    }

    fn delete(&mut self, key: &str) -> Result<bool, NvError> {
        if key.is_empty() {
            return Err(NvError::InvalidKey);
        }
        if let Some(mut old) = self.entries.remove(key) {
            old.zeroize();
            Ok(true)
        } else {
            Ok(false)
        }
    }

    fn len(&self, key: &str) -> Result<Option<usize>, NvError> {
        if key.is_empty() {
            return Err(NvError::InvalidKey);
        }
        Ok(self.entries.get(key).map(Vec::len))
    }
}

const DEV_META_HAS_NWK_FC: u8 = 1 << 0;
const DEV_META_HAS_APS_FC: u8 = 1 << 1;
const DEV_META_IS_END_DEVICE: u8 = 1 << 2;
const DEV_META_RX_ON_WHEN_IDLE: u8 = 1 << 3;
const DEV_META_HAS_ED_TIMEOUT: u8 = 1 << 4;

/// Per-device persistent entry stored inside a [`CoordinatorSnapshot`].
#[derive(Clone, Eq)]
pub struct DeviceSnapshotEntry {
    pub ieee_addr: u64,
    pub short_addr: u16,
    pub incoming_nwk_fc: u32,
    pub incoming_aps_fc: u32,
    pub link_key: Option<[u8; 16]>,
    pub has_nwk_fc: bool,
    pub has_aps_fc: bool,
    pub is_end_device: bool,
    pub rx_on_when_idle: bool,
    pub end_device_timeout_idx: Option<u8>,
}

impl PartialEq for DeviceSnapshotEntry {
    fn eq(&self, other: &Self) -> bool {
        let keys_eq = match (&self.link_key, &other.link_key) {
            (Some(a), Some(b)) => bool::from(a.ct_eq(b)),
            (None, None) => true,
            _ => false,
        };
        self.ieee_addr == other.ieee_addr
            && self.short_addr == other.short_addr
            && self.incoming_nwk_fc == other.incoming_nwk_fc
            && self.incoming_aps_fc == other.incoming_aps_fc
            && self.has_nwk_fc == other.has_nwk_fc
            && self.has_aps_fc == other.has_aps_fc
            && self.is_end_device == other.is_end_device
            && self.rx_on_when_idle == other.rx_on_when_idle
            && self.end_device_timeout_idx == other.end_device_timeout_idx
            && keys_eq
    }
}

impl fmt::Debug for DeviceSnapshotEntry {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("DeviceSnapshotEntry")
            .field("ieee_addr", &self.ieee_addr)
            .field("short_addr", &self.short_addr)
            .field("incoming_nwk_fc", &self.incoming_nwk_fc)
            .field("incoming_aps_fc", &self.incoming_aps_fc)
            .field("has_nwk_fc", &self.has_nwk_fc)
            .field("has_aps_fc", &self.has_aps_fc)
            .field("is_end_device", &self.is_end_device)
            .field("rx_on_when_idle", &self.rx_on_when_idle)
            .field("end_device_timeout_idx", &self.end_device_timeout_idx)
            .field(
                "link_key",
                &if self.link_key.is_some() {
                    "Some([REDACTED])"
                } else {
                    "None"
                },
            )
            .finish()
    }
}

impl Drop for DeviceSnapshotEntry {
    fn drop(&mut self) {
        if let Some(ref mut k) = self.link_key {
            k.zeroize();
        }
    }
}

/// Per-GPD persistent security key entry stored inside a [`CoordinatorSnapshot`].
#[derive(Clone, Eq)]
pub struct GpKeySnapshotEntry {
    pub app_id: u8,
    pub device_id: u64,
    pub endpoint: u8,
    pub key: [u8; 16],
    pub last_fc: Option<u32>,
    pub sec_key_type: u8,
}

impl PartialEq for GpKeySnapshotEntry {
    fn eq(&self, other: &Self) -> bool {
        self.app_id == other.app_id
            && self.device_id == other.device_id
            && self.endpoint == other.endpoint
            && self.last_fc == other.last_fc
            && self.sec_key_type == other.sec_key_type
            && bool::from(self.key.ct_eq(&other.key))
    }
}

impl fmt::Debug for GpKeySnapshotEntry {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("GpKeySnapshotEntry")
            .field("app_id", &self.app_id)
            .field("device_id", &self.device_id)
            .field("endpoint", &self.endpoint)
            .field("key", &"[REDACTED]")
            .field("last_fc", &self.last_fc)
            .field("sec_key_type", &self.sec_key_type)
            .finish()
    }
}

impl Drop for GpKeySnapshotEntry {
    fn drop(&mut self) {
        self.key.zeroize();
    }
}

/// Per-GPD persistent replay counter entry stored inside a [`CoordinatorSnapshot`]
/// (preserves replay protection across reboots for shared-NWK-key GPDs as well).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct GpReplaySnapshotEntry {
    pub app_id: u8,
    pub device_id: u64,
    pub endpoint: u8,
    pub last_fc: u32,
}

/// Full `#![no_std]` coordinator persistence snapshot for NV flash / database serialization.
#[derive(Clone, Eq)]
pub struct CoordinatorSnapshot {
    pub pan_id: u16,
    pub extended_pan_id: u64,
    pub ext_addr: u64,
    pub channel: u8,
    pub nwk_update_id: u8,
    pub network_key: [u8; 16],
    pub network_key_seq_num: u8,
    pub outgoing_nwk_fc: u32,
    pub tc_link_key: [u8; 16],
    pub outgoing_aps_fc: u32,
    pub devices: Vec<DeviceSnapshotEntry>,
    pub gp_keys: Vec<GpKeySnapshotEntry>,
    pub gp_replay: Vec<GpReplaySnapshotEntry>,
}

impl PartialEq for CoordinatorSnapshot {
    fn eq(&self, other: &Self) -> bool {
        self.pan_id == other.pan_id
            && self.extended_pan_id == other.extended_pan_id
            && self.ext_addr == other.ext_addr
            && self.channel == other.channel
            && self.nwk_update_id == other.nwk_update_id
            && bool::from(self.network_key.ct_eq(&other.network_key))
            && self.network_key_seq_num == other.network_key_seq_num
            && self.outgoing_nwk_fc == other.outgoing_nwk_fc
            && bool::from(self.tc_link_key.ct_eq(&other.tc_link_key))
            && self.outgoing_aps_fc == other.outgoing_aps_fc
            && self.devices == other.devices
            && self.gp_keys == other.gp_keys
            && self.gp_replay == other.gp_replay
    }
}

impl fmt::Debug for CoordinatorSnapshot {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CoordinatorSnapshot")
            .field("pan_id", &self.pan_id)
            .field("extended_pan_id", &self.extended_pan_id)
            .field("ext_addr", &self.ext_addr)
            .field("channel", &self.channel)
            .field("nwk_update_id", &self.nwk_update_id)
            .field("network_key", &"[REDACTED]")
            .field("network_key_seq_num", &self.network_key_seq_num)
            .field("outgoing_nwk_fc", &self.outgoing_nwk_fc)
            .field("tc_link_key", &"[REDACTED]")
            .field("outgoing_aps_fc", &self.outgoing_aps_fc)
            .field("devices", &self.devices)
            .field("gp_keys", &self.gp_keys)
            .field("gp_replay", &self.gp_replay)
            .finish()
    }
}

impl Drop for CoordinatorSnapshot {
    fn drop(&mut self) {
        self.network_key.zeroize();
        self.tc_link_key.zeroize();
    }
}

/// Compute the exact encoded byte length of `snap` before writing, preventing buffer overflows
/// at any device count.
pub fn snapshot_encoded_len(snap: &CoordinatorSnapshot) -> usize {
    // Fixed scalar TLVs:
    // PAN_ID(2) + EPAN_ID(8) + EXT_ADDR(8) + CHANNEL(1) + NWK_UPDATE_ID(1)
    // + NWK_KEY(16) + NWK_KEY_SEQ(1) + OUT_NWK_FC(4) + TC_LINK_KEY(16) + OUT_APS_FC(4)
    // = 10 TLVs * 3B header + 61B values = 91 bytes.
    const FIXED_TLVS_LEN: usize = 10 * TLV_HEADER_LEN + (2 + 8 + 8 + 1 + 1 + 16 + 1 + 4 + 16 + 4);
    let mut total = SNAPSHOT_HEADER_LEN + FIXED_TLVS_LEN;
    for dev in &snap.devices {
        // ieee(8) + short(2) + in_nwk_fc(4) + in_aps_fc(4) + has_key(1) [+ link_key(16)] + meta_flags(1) + ed_timeout_idx(1)
        let val_len = if dev.link_key.is_some() { 37 } else { 21 };
        total += TLV_HEADER_LEN + val_len;
    }
    // app_id(1) + device_id(8) + key(16) [+ last_fc(4)]
    // [+ endpoint(1) if non-zero or sec_key_type != 0] [+ sec_key_type(1) if non-zero]
    // = 25/26/27/29/30/31 B.
    for gp in &snap.gp_keys {
        let base = if gp.last_fc.is_some() { 29 } else { 25 };
        let val_len = if gp.sec_key_type != 0 {
            base + 2
        } else {
            base + usize::from(gp.endpoint != 0)
        };
        total += TLV_HEADER_LEN + val_len;
    }
    // app_id(1) + device_id(8) + last_fc(4) [+ endpoint(1) if non-zero] = 13 or 14 B.
    for entry in &snap.gp_replay {
        let val_len = 13 + usize::from(entry.endpoint != 0);
        total += TLV_HEADER_LEN + val_len;
    }
    // Trailing CRC-32 integrity TLV: tag(1) + len(2) + crc32(4).
    total += TLV_HEADER_LEN + 4;
    total
}

fn write_tlv(out: &mut [u8], pos: &mut usize, tag: u8, value: &[u8]) {
    out[*pos] = tag;
    out[*pos + 1..*pos + 3].copy_from_slice(&(value.len() as u16).to_le_bytes());
    *pos += 3;
    out[*pos..*pos + value.len()].copy_from_slice(value);
    *pos += value.len();
}

/// Encode `snap` into a caller-supplied buffer `out` using versioned TLV framing.
///
/// Pre-computes the exact required length via [`snapshot_encoded_len`] and returns
/// [`NvError::BufferTooSmall`] without partial writes if `out.len() < needed`.
pub fn encode_snapshot_into(snap: &CoordinatorSnapshot, out: &mut [u8]) -> Result<usize, NvError> {
    let needed = snapshot_encoded_len(snap);
    if out.len() < needed {
        return Err(NvError::BufferTooSmall {
            needed,
            available: out.len(),
        });
    }
    let payload_len = needed - SNAPSHOT_HEADER_LEN;
    let payload_len_u32 = u32::try_from(payload_len).map_err(|_| NvError::StorageFull)?;

    out[0..4].copy_from_slice(&SNAPSHOT_MAGIC);
    out[4..6].copy_from_slice(&SNAPSHOT_VERSION.to_le_bytes());
    out[6..10].copy_from_slice(&payload_len_u32.to_le_bytes());

    let mut pos = SNAPSHOT_HEADER_LEN;
    write_tlv(out, &mut pos, TAG_PAN_ID, &snap.pan_id.to_le_bytes());
    write_tlv(
        out,
        &mut pos,
        TAG_EXTENDED_PAN_ID,
        &snap.extended_pan_id.to_le_bytes(),
    );
    write_tlv(out, &mut pos, TAG_EXT_ADDR, &snap.ext_addr.to_le_bytes());
    write_tlv(out, &mut pos, TAG_CHANNEL, &[snap.channel]);
    write_tlv(out, &mut pos, TAG_NWK_UPDATE_ID, &[snap.nwk_update_id]);
    write_tlv(out, &mut pos, TAG_NWK_KEY, &snap.network_key);
    write_tlv(out, &mut pos, TAG_NWK_KEY_SEQ, &[snap.network_key_seq_num]);
    write_tlv(
        out,
        &mut pos,
        TAG_OUTGOING_NWK_FC,
        &snap.outgoing_nwk_fc.to_le_bytes(),
    );
    write_tlv(out, &mut pos, TAG_TC_LINK_KEY, &snap.tc_link_key);
    write_tlv(
        out,
        &mut pos,
        TAG_OUTGOING_APS_FC,
        &snap.outgoing_aps_fc.to_le_bytes(),
    );

    for dev in &snap.devices {
        let val_len: u16 = if dev.link_key.is_some() { 37 } else { 21 };
        out[pos] = TAG_DEVICE_ENTRY;
        out[pos + 1..pos + 3].copy_from_slice(&val_len.to_le_bytes());
        pos += TLV_HEADER_LEN;
        out[pos..pos + 8].copy_from_slice(&dev.ieee_addr.to_le_bytes());
        out[pos + 8..pos + 10].copy_from_slice(&dev.short_addr.to_le_bytes());
        out[pos + 10..pos + 14].copy_from_slice(&dev.incoming_nwk_fc.to_le_bytes());
        out[pos + 14..pos + 18].copy_from_slice(&dev.incoming_aps_fc.to_le_bytes());
        let mut meta_flags = 0u8;
        if dev.has_nwk_fc {
            meta_flags |= DEV_META_HAS_NWK_FC;
        }
        if dev.has_aps_fc {
            meta_flags |= DEV_META_HAS_APS_FC;
        }
        if dev.is_end_device {
            meta_flags |= DEV_META_IS_END_DEVICE;
        }
        if dev.rx_on_when_idle {
            meta_flags |= DEV_META_RX_ON_WHEN_IDLE;
        }
        let ed_timeout_raw = if let Some(idx) = dev.end_device_timeout_idx {
            meta_flags |= DEV_META_HAS_ED_TIMEOUT;
            idx
        } else {
            0
        };
        if let Some(ref key) = dev.link_key {
            out[pos + 18] = 1;
            out[pos + 19..pos + 35].copy_from_slice(key);
            out[pos + 35] = meta_flags;
            out[pos + 36] = ed_timeout_raw;
            pos += 37;
        } else {
            out[pos + 18] = 0;
            out[pos + 19] = meta_flags;
            out[pos + 20] = ed_timeout_raw;
            pos += 21;
        }
    }
    for gp in &snap.gp_keys {
        let base: u16 = if gp.last_fc.is_some() { 29 } else { 25 };
        let val_len: u16 = if gp.sec_key_type != 0 {
            base + 2
        } else {
            base + u16::from(gp.endpoint != 0)
        };
        out[pos] = TAG_GP_KEY;
        out[pos + 1..pos + 3].copy_from_slice(&val_len.to_le_bytes());
        pos += TLV_HEADER_LEN;
        out[pos] = gp.app_id;
        out[pos + 1..pos + 9].copy_from_slice(&gp.device_id.to_le_bytes());
        out[pos + 9..pos + 25].copy_from_slice(&gp.key);
        if let Some(fc) = gp.last_fc {
            out[pos + 25..pos + 29].copy_from_slice(&fc.to_le_bytes());
            if gp.sec_key_type != 0 {
                out[pos + 29] = gp.endpoint;
                out[pos + 30] = gp.sec_key_type;
                pos += 31;
            } else if gp.endpoint != 0 {
                out[pos + 29] = gp.endpoint;
                pos += 30;
            } else {
                pos += 29;
            }
        } else if gp.sec_key_type != 0 {
            out[pos + 25] = gp.endpoint;
            out[pos + 26] = gp.sec_key_type;
            pos += 27;
        } else if gp.endpoint != 0 {
            out[pos + 25] = gp.endpoint;
            pos += 26;
        } else {
            pos += 25;
        }
    }
    for entry in &snap.gp_replay {
        let val_len: u16 = 13 + u16::from(entry.endpoint != 0);
        out[pos] = TAG_GP_REPLAY;
        out[pos + 1..pos + 3].copy_from_slice(&val_len.to_le_bytes());
        pos += TLV_HEADER_LEN;
        out[pos] = entry.app_id;
        out[pos + 1..pos + 9].copy_from_slice(&entry.device_id.to_le_bytes());
        out[pos + 9..pos + 13].copy_from_slice(&entry.last_fc.to_le_bytes());
        if entry.endpoint != 0 {
            out[pos + 13] = entry.endpoint;
            pos += 14;
        } else {
            pos += 13;
        }
    }
    let crc = crc32_ieee(&out[..pos]);
    write_tlv(out, &mut pos, TAG_CRC32, &crc.to_le_bytes());
    debug_assert_eq!(pos, needed);
    Ok(pos)
}

/// Encode `snap` into a newly allocated, exact-sized versioned TLV `Vec<u8>`.
pub fn encode_snapshot(snap: &CoordinatorSnapshot) -> Vec<u8> {
    let needed = snapshot_encoded_len(snap);
    let mut out = vec![0u8; needed];
    let Ok(written) = encode_snapshot_into(snap, &mut out) else {
        panic!("exact pre-computed snapshot buffer");
    };
    out.truncate(written);
    out
}

/// Decode a versioned TLV [`CoordinatorSnapshot`] from `bytes`.
///
/// Unknown TLV tags are skipped for forward compatibility; malformed headers, unsupported
/// versions, truncated payloads, or missing required fields return [`NvError::BackendError`].
pub fn decode_snapshot(bytes: &[u8]) -> Result<CoordinatorSnapshot, NvError> {
    if bytes.len() < SNAPSHOT_HEADER_LEN {
        return Err(NvError::BackendError);
    }
    if bytes[0..4] != SNAPSHOT_MAGIC {
        return Err(NvError::BackendError);
    }
    let version = u16::from_le_bytes([bytes[4], bytes[5]]);
    if version == 0 || version > SNAPSHOT_VERSION {
        return Err(NvError::BackendError);
    }
    let payload_len = u32::from_le_bytes([bytes[6], bytes[7], bytes[8], bytes[9]]) as usize;
    let end = SNAPSHOT_HEADER_LEN
        .checked_add(payload_len)
        .ok_or(NvError::BackendError)?;
    if bytes.len() != end {
        return Err(NvError::BackendError);
    }

    let mut pan_id: Option<u16> = None;
    let mut extended_pan_id: Option<u64> = None;
    let mut ext_addr: Option<u64> = None;
    let mut channel: Option<u8> = None;
    let mut nwk_update_id: u8 = 0;
    let mut network_key: Option<Zeroizing<[u8; 16]>> = None;
    let mut network_key_seq_num: u8 = 0;
    let mut outgoing_nwk_fc: Option<u32> = None;
    let mut tc_link_key: Option<Zeroizing<[u8; 16]>> = None;
    let mut outgoing_aps_fc: Option<u32> = None;
    // Pre-scan TLV headers to count device & GP key entries so neither Vec reallocates
    // (which would copy unzeroized keys into freed heap buffers).
    let mut est_devs = 0usize;
    let mut est_gp_keys = 0usize;
    let mut est_gp_replay = 0usize;
    let mut scan = SNAPSHOT_HEADER_LEN;
    while scan + TLV_HEADER_LEN <= end {
        let tag = bytes[scan];
        let len = u16::from_le_bytes([bytes[scan + 1], bytes[scan + 2]]) as usize;
        scan += TLV_HEADER_LEN;
        if end - scan < len {
            break;
        }
        if tag == TAG_DEVICE_ENTRY && len >= 19 && est_devs < MAX_SNAPSHOT_DEVICES {
            est_devs += 1;
        } else if tag == TAG_GP_KEY && est_gp_keys < MAX_SNAPSHOT_GP_KEYS {
            est_gp_keys += 1;
        } else if tag == TAG_GP_REPLAY && est_gp_replay < MAX_SNAPSHOT_GP_REPLAY {
            est_gp_replay += 1;
        }
        scan += len;
    }
    let mut devices = Vec::with_capacity(est_devs);
    let mut gp_keys = Vec::with_capacity(est_gp_keys);
    let mut gp_replay = Vec::with_capacity(est_gp_replay);

    let mut pos = SNAPSHOT_HEADER_LEN;
    let mut saw_crc32 = false;
    while pos < end {
        let tlv_start = pos;
        if end - pos < TLV_HEADER_LEN {
            return Err(NvError::BackendError);
        }
        let tag = bytes[pos];
        let len = u16::from_le_bytes([bytes[pos + 1], bytes[pos + 2]]) as usize;
        pos += TLV_HEADER_LEN;
        if end - pos < len {
            return Err(NvError::BackendError);
        }
        let val = &bytes[pos..pos + len];
        pos += len;

        match tag {
            TAG_PAN_ID if len == 2 => {
                pan_id = Some(u16::from_le_bytes([val[0], val[1]]));
            }
            TAG_EXTENDED_PAN_ID if len == 8 => {
                let mut raw = [0u8; 8];
                raw.copy_from_slice(val);
                extended_pan_id = Some(u64::from_le_bytes(raw));
            }
            TAG_EXT_ADDR if len == 8 => {
                let mut raw = [0u8; 8];
                raw.copy_from_slice(val);
                ext_addr = Some(u64::from_le_bytes(raw));
            }
            TAG_CHANNEL if len == 1 => {
                channel = Some(val[0]);
            }
            TAG_NWK_UPDATE_ID if len == 1 => {
                nwk_update_id = val[0];
            }
            TAG_NWK_KEY if len == 16 => {
                let mut k = Zeroizing::new([0u8; 16]);
                k.copy_from_slice(val);
                network_key = Some(k);
            }
            TAG_NWK_KEY_SEQ if len == 1 => {
                network_key_seq_num = val[0];
            }
            TAG_OUTGOING_NWK_FC if len == 4 => {
                outgoing_nwk_fc = Some(u32::from_le_bytes([val[0], val[1], val[2], val[3]]));
            }
            TAG_TC_LINK_KEY if len == 16 => {
                let mut k = Zeroizing::new([0u8; 16]);
                k.copy_from_slice(val);
                tc_link_key = Some(k);
            }
            TAG_OUTGOING_APS_FC if len == 4 => {
                outgoing_aps_fc = Some(u32::from_le_bytes([val[0], val[1], val[2], val[3]]));
            }
            TAG_DEVICE_ENTRY => {
                if len < 19 {
                    return Err(NvError::BackendError);
                }
                let mut ieee = [0u8; 8];
                ieee.copy_from_slice(&val[0..8]);
                let short_addr = u16::from_le_bytes([val[8], val[9]]);
                let incoming_nwk_fc = u32::from_le_bytes([val[10], val[11], val[12], val[13]]);
                let incoming_aps_fc = u32::from_le_bytes([val[14], val[15], val[16], val[17]]);
                let (link_key, base_len) = match val[18] {
                    0 => (None, 19usize),
                    1 => {
                        if len < 35 {
                            return Err(NvError::BackendError);
                        }
                        let mut k = [0u8; 16];
                        k.copy_from_slice(&val[19..35]);
                        (Some(k), 35usize)
                    }
                    _ => return Err(NvError::BackendError),
                };
                if len == base_len + 1 {
                    return Err(NvError::BackendError);
                }
                let (
                    has_nwk_fc,
                    has_aps_fc,
                    is_end_device,
                    rx_on_when_idle,
                    end_device_timeout_idx,
                ) = if len >= base_len + 2 {
                    let meta_flags = val[base_len];
                    let ed_timeout_raw = val[base_len + 1];
                    (
                        (meta_flags & DEV_META_HAS_NWK_FC) != 0,
                        (meta_flags & DEV_META_HAS_APS_FC) != 0,
                        (meta_flags & DEV_META_IS_END_DEVICE) != 0,
                        (meta_flags & DEV_META_RX_ON_WHEN_IDLE) != 0,
                        ((meta_flags & DEV_META_HAS_ED_TIMEOUT) != 0).then_some(ed_timeout_raw),
                    )
                } else {
                    (incoming_nwk_fc > 0, incoming_aps_fc > 0, false, true, None)
                };
                if devices.len() < MAX_SNAPSHOT_DEVICES {
                    devices.push(DeviceSnapshotEntry {
                        ieee_addr: u64::from_le_bytes(ieee),
                        short_addr,
                        incoming_nwk_fc,
                        incoming_aps_fc,
                        link_key,
                        has_nwk_fc,
                        has_aps_fc,
                        is_end_device,
                        rx_on_when_idle,
                        end_device_timeout_idx,
                    });
                }
            }
            TAG_GP_KEY if matches!(len, 25 | 26 | 27 | 29 | 30 | 31) => {
                if gp_keys.len() < MAX_SNAPSHOT_GP_KEYS {
                    let app_id = val[0];
                    let mut dev_id = [0u8; 8];
                    dev_id.copy_from_slice(&val[1..9]);
                    let mut key = [0u8; 16];
                    key.copy_from_slice(&val[9..25]);
                    let (last_fc, endpoint, sec_key_type) = match len {
                        25 => (None, 0, 0),
                        26 => (None, val[25], 0),
                        27 => (None, val[25], val[26]),
                        29 => (
                            Some(u32::from_le_bytes([val[25], val[26], val[27], val[28]])),
                            0,
                            0,
                        ),
                        30 => (
                            Some(u32::from_le_bytes([val[25], val[26], val[27], val[28]])),
                            val[29],
                            0,
                        ),
                        31 => (
                            Some(u32::from_le_bytes([val[25], val[26], val[27], val[28]])),
                            val[29],
                            val[30],
                        ),
                        _ => unreachable!(),
                    };
                    gp_keys.push(GpKeySnapshotEntry {
                        app_id,
                        device_id: u64::from_le_bytes(dev_id),
                        endpoint,
                        key,
                        last_fc,
                        sec_key_type,
                    });
                }
            }
            TAG_GP_REPLAY if matches!(len, 13 | 14) => {
                if gp_replay.len() < MAX_SNAPSHOT_GP_REPLAY {
                    let app_id = val[0];
                    let mut dev_id = [0u8; 8];
                    dev_id.copy_from_slice(&val[1..9]);
                    let last_fc = u32::from_le_bytes([val[9], val[10], val[11], val[12]]);
                    let endpoint = if len == 14 { val[13] } else { 0 };
                    gp_replay.push(GpReplaySnapshotEntry {
                        app_id,
                        device_id: u64::from_le_bytes(dev_id),
                        endpoint,
                        last_fc,
                    });
                }
            }
            TAG_CRC32 if len == 4 => {
                if saw_crc32 || pos != end {
                    return Err(NvError::BackendError);
                }
                let stored_crc = u32::from_le_bytes([val[0], val[1], val[2], val[3]]);
                let computed_crc = crc32_ieee(&bytes[..tlv_start]);
                if stored_crc != computed_crc {
                    return Err(NvError::BackendError);
                }
                saw_crc32 = true;
            }
            // Reject known scalar/fixed-size tags with wrong lengths; skip unknown future tags.
            TAG_PAN_ID | TAG_EXTENDED_PAN_ID | TAG_EXT_ADDR | TAG_CHANNEL | TAG_NWK_UPDATE_ID
            | TAG_NWK_KEY | TAG_NWK_KEY_SEQ | TAG_OUTGOING_NWK_FC | TAG_TC_LINK_KEY
            | TAG_OUTGOING_APS_FC | TAG_GP_KEY | TAG_GP_REPLAY | TAG_CRC32 => {
                return Err(NvError::BackendError)
            }
            _ => {}
        }
    }
    if version >= 2 && !saw_crc32 {
        return Err(NvError::BackendError);
    }

    let pan_id = pan_id.ok_or(NvError::BackendError)?;
    let channel = channel.ok_or(NvError::BackendError)?;
    if pan_id == 0xFFFF || !matches!(channel, 11..=26) {
        return Err(NvError::BackendError);
    }

    Ok(CoordinatorSnapshot {
        pan_id,
        extended_pan_id: extended_pan_id.ok_or(NvError::BackendError)?,
        ext_addr: ext_addr.ok_or(NvError::BackendError)?,
        channel,
        nwk_update_id,
        network_key: *network_key.ok_or(NvError::BackendError)?,
        network_key_seq_num,
        outgoing_nwk_fc: outgoing_nwk_fc.ok_or(NvError::BackendError)?,
        tc_link_key: *tc_link_key.ok_or(NvError::BackendError)?,
        outgoing_aps_fc: outgoing_aps_fc.ok_or(NvError::BackendError)?,
        devices,
        gp_keys,
        gp_replay,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::string::ToString;

    #[test]
    fn mem_nv_store_roundtrip_errors_and_delete() {
        let mut store = MemNvStore::new();
        assert_eq!(store.entry_count(), 0);
        assert_eq!(store.len("nwk_key"), Ok(None));
        assert_eq!(store.is_empty("nwk_key"), Ok(true));
        assert_eq!(
            store.read("nwk_key", &mut [0u8; 16]),
            Err(NvError::NotFound)
        );
        assert_eq!(store.read_vec("nwk_key"), Err(NvError::NotFound));
        assert_eq!(store.delete("nwk_key"), Ok(false));

        // Invalid empty key
        assert_eq!(store.write("", &[1]), Err(NvError::InvalidKey));
        assert_eq!(store.read("", &mut [0u8; 4]), Err(NvError::InvalidKey));
        assert_eq!(store.len(""), Err(NvError::InvalidKey));
        assert_eq!(store.delete(""), Err(NvError::InvalidKey));

        // Write and read back
        let key_bytes = [0xAAu8; 16];
        store.write("nwk_key", &key_bytes).unwrap();
        assert_eq!(store.entry_count(), 1);
        assert_eq!(store.len("nwk_key"), Ok(Some(16)));
        assert_eq!(store.is_empty("nwk_key"), Ok(false));
        assert_eq!(
            store.read("nwk_key", &mut [0u8; 8]),
            Err(NvError::BufferTooSmall {
                needed: 16,
                available: 8
            })
        );
        let mut out = [0u8; 32];
        assert_eq!(store.read("nwk_key", &mut out), Ok(16));
        assert_eq!(&out[..16], &key_bytes);
        assert_eq!(store.read_vec("nwk_key").unwrap(), key_bytes);

        // Overwrite & delete
        store.write("nwk_key", &[1, 2, 3]).unwrap();
        assert_eq!(store.read_vec("nwk_key").unwrap(), [1, 2, 3]);
        assert_eq!(store.delete("nwk_key"), Ok(true));
        assert_eq!(store.entry_count(), 0);

        // Display + core::error::Error
        assert!(!NvError::NotFound.to_string().is_empty());
        assert!(!NvError::StorageFull.to_string().is_empty());
        assert!(!NvError::BackendError.to_string().is_empty());
    }

    #[test]
    fn mem_nv_store_debug_redacts_secrets_and_clear_empties() {
        let mut store = MemNvStore::new();
        store
            .write("secret_nwk_key", b"SUPER_SECRET_KEY_BYTES")
            .unwrap();
        let dbg = alloc::format!("{store:?}");
        assert!(dbg.contains("entry_count: 1"));
        assert!(!dbg.contains("secret_nwk_key"));
        assert!(!dbg.contains("SUPER_SECRET"));
        store.clear();
        assert_eq!(store.entry_count(), 0);
        assert_eq!(store.len("secret_nwk_key"), Ok(None));
    }

    #[test]
    fn round5_gp_keys_snapshot_tlv_roundtrip_redaction_and_cap() {
        let gp_entries = vec![
            GpKeySnapshotEntry {
                app_id: 0,
                device_id: 0x0102_0304,
                endpoint: 0,
                key: [0x11; 16],
                last_fc: None,
                sec_key_type: 0,
            },
            GpKeySnapshotEntry {
                app_id: 2,
                device_id: 0x0015_8D00_0102_0304,
                endpoint: 2,
                key: [0x22; 16],
                last_fc: Some(0xDEAD_BEEF),
                sec_key_type: 7,
            },
        ];
        // Debug redacts key bytes.
        let dbg = alloc::format!("{:?}", gp_entries[0]);
        assert!(dbg.contains("[REDACTED]"));
        assert!(!dbg.contains("17, 17"));

        let snap = CoordinatorSnapshot {
            pan_id: 0x1A62,
            extended_pan_id: 0x0012_4B00_14A5_0001,
            ext_addr: 0x0012_4B00_14A5_0001,
            channel: 15,
            nwk_update_id: 1,
            network_key: [0xAA; 16],
            network_key_seq_num: 0,
            outgoing_nwk_fc: 100,
            tc_link_key: [0xBB; 16],
            outgoing_aps_fc: 200,
            devices: Vec::new(),
            gp_keys: gp_entries.clone(),
            gp_replay: Vec::new(),
        };
        let encoded = encode_snapshot(&snap);
        assert_eq!(encoded.len(), snapshot_encoded_len(&snap));
        let decoded = decode_snapshot(&encoded).unwrap();
        assert_eq!(decoded, snap);
        assert_eq!(decoded.gp_keys, gp_entries);
        assert_eq!(decoded.gp_keys[0].last_fc, None);
        assert_eq!(decoded.gp_keys[1].last_fc, Some(0xDEAD_BEEF));

        // Cap at MAX_SNAPSHOT_GP_KEYS (32) when decoding more than 32 entries.
        let mut many_snap = snap.clone();
        many_snap.gp_keys = (0..36u64)
            .map(|i| GpKeySnapshotEntry {
                app_id: 0,
                device_id: 0x1000 + i,
                endpoint: 0,
                key: [i as u8; 16],
                last_fc: Some(100 + i as u32),
                sec_key_type: 0,
            })
            .collect();
        let many_blob = encode_snapshot(&many_snap);
        let decoded_many = decode_snapshot(&many_blob).unwrap();
        assert_eq!(decoded_many.gp_keys.len(), MAX_SNAPSHOT_GP_KEYS);
        assert_eq!(decoded_many.gp_keys[0].device_id, 0x1000);
        assert_eq!(decoded_many.gp_keys[31].device_id, 0x1000 + 31);

        // Wrong-length TAG_GP_KEY (24 bytes instead of 25) is rejected.
        let mut bad_snap = snap;
        bad_snap.gp_keys.clear();
        let mut bad_blob = encode_snapshot(&bad_snap);
        let orig_payload_len =
            u32::from_le_bytes([bad_blob[6], bad_blob[7], bad_blob[8], bad_blob[9]]);
        let new_payload_len = orig_payload_len + (TLV_HEADER_LEN + 24) as u32;
        bad_blob[6..10].copy_from_slice(&new_payload_len.to_le_bytes());
        bad_blob.push(TAG_GP_KEY);
        bad_blob.extend_from_slice(&24u16.to_le_bytes());
        bad_blob.extend_from_slice(&[0u8; 24]);
        assert_eq!(decode_snapshot(&bad_blob), Err(NvError::BackendError));
    }

    #[test]
    fn round9_decode_snapshot_prescan_gates_undersized_device_entry() {
        let snap = CoordinatorSnapshot {
            pan_id: 0x1A62,
            extended_pan_id: 0x0012_4B00_14A5_0001,
            ext_addr: 0x0012_4B00_14A5_0001,
            channel: 15,
            nwk_update_id: 1,
            network_key: [0xAA; 16],
            network_key_seq_num: 0,
            outgoing_nwk_fc: 100,
            tc_link_key: [0xBB; 16],
            outgoing_aps_fc: 200,
            devices: Vec::new(),
            gp_keys: Vec::new(),
            gp_replay: Vec::new(),
        };
        let mut blob = encode_snapshot(&snap);
        let orig_payload_len = u32::from_le_bytes([blob[6], blob[7], blob[8], blob[9]]);
        // Append 1000 zero-length TAG_DEVICE_ENTRY TLVs (len < 19): pre-scan must not
        // preallocate 1000 DeviceSnapshot slots, and decode must reject the malformed TLV.
        let count = 1000u32;
        let new_payload_len = orig_payload_len + count * TLV_HEADER_LEN as u32;
        blob[6..10].copy_from_slice(&new_payload_len.to_le_bytes());
        for _ in 0..count {
            blob.push(TAG_DEVICE_ENTRY);
            blob.extend_from_slice(&0u16.to_le_bytes());
        }
        assert_eq!(decode_snapshot(&blob), Err(NvError::BackendError));
    }
}
