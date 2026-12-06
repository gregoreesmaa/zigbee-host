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
/// Current [`CoordinatorSnapshot`] binary TLV schema version (`1`).
pub const SNAPSHOT_VERSION: u16 = 1;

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
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct MemNvStore {
    entries: BTreeMap<String, Vec<u8>>,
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

    /// Remove all stored entries.
    pub fn clear(&mut self) {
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
        self.entries.insert(key.to_string(), value.to_vec());
        Ok(())
    }

    fn delete(&mut self, key: &str) -> Result<bool, NvError> {
        if key.is_empty() {
            return Err(NvError::InvalidKey);
        }
        Ok(self.entries.remove(key).is_some())
    }

    fn len(&self, key: &str) -> Result<Option<usize>, NvError> {
        if key.is_empty() {
            return Err(NvError::InvalidKey);
        }
        Ok(self.entries.get(key).map(Vec::len))
    }
}

/// Per-device persistent entry stored inside a [`CoordinatorSnapshot`].
#[derive(Clone, Eq)]
pub struct DeviceSnapshotEntry {
    pub ieee_addr: u64,
    pub short_addr: u16,
    pub incoming_nwk_fc: u32,
    pub incoming_aps_fc: u32,
    pub link_key: Option<[u8; 16]>,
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
        // ieee(8) + short(2) + in_nwk_fc(4) + in_aps_fc(4) + has_key(1) [+ link_key(16)]
        let val_len = if dev.link_key.is_some() { 35 } else { 19 };
        total += TLV_HEADER_LEN + val_len;
    }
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
        let val_len: u16 = if dev.link_key.is_some() { 35 } else { 19 };
        out[pos] = TAG_DEVICE_ENTRY;
        out[pos + 1..pos + 3].copy_from_slice(&val_len.to_le_bytes());
        pos += TLV_HEADER_LEN;
        out[pos..pos + 8].copy_from_slice(&dev.ieee_addr.to_le_bytes());
        out[pos + 8..pos + 10].copy_from_slice(&dev.short_addr.to_le_bytes());
        out[pos + 10..pos + 14].copy_from_slice(&dev.incoming_nwk_fc.to_le_bytes());
        out[pos + 14..pos + 18].copy_from_slice(&dev.incoming_aps_fc.to_le_bytes());
        if let Some(ref key) = dev.link_key {
            out[pos + 18] = 1;
            out[pos + 19..pos + 35].copy_from_slice(key);
            pos += 35;
        } else {
            out[pos + 18] = 0;
            pos += 19;
        }
    }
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
    if version != SNAPSHOT_VERSION {
        return Err(NvError::BackendError);
    }
    let payload_len = u32::from_le_bytes([bytes[6], bytes[7], bytes[8], bytes[9]]) as usize;
    let end = SNAPSHOT_HEADER_LEN
        .checked_add(payload_len)
        .ok_or(NvError::BackendError)?;
    if bytes.len() < end {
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
    // Pre-scan TLV headers to count device entries so `devices` never reallocates
    // (which would copy unzeroized TCLKs into freed heap buffers).
    let mut est_devs = 0usize;
    let mut scan = SNAPSHOT_HEADER_LEN;
    while scan + TLV_HEADER_LEN <= end {
        let tag = bytes[scan];
        let len = u16::from_le_bytes([bytes[scan + 1], bytes[scan + 2]]) as usize;
        scan += TLV_HEADER_LEN;
        if end - scan < len {
            break;
        }
        if tag == TAG_DEVICE_ENTRY {
            est_devs += 1;
        }
        scan += len;
    }
    let mut devices = Vec::with_capacity(est_devs);

    let mut pos = SNAPSHOT_HEADER_LEN;
    while pos < end {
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
                let link_key = match val[18] {
                    0 => None,
                    1 => {
                        if len < 35 {
                            return Err(NvError::BackendError);
                        }
                        let mut k = [0u8; 16];
                        k.copy_from_slice(&val[19..35]);
                        Some(k)
                    }
                    _ => return Err(NvError::BackendError),
                };
                devices.push(DeviceSnapshotEntry {
                    ieee_addr: u64::from_le_bytes(ieee),
                    short_addr,
                    incoming_nwk_fc,
                    incoming_aps_fc,
                    link_key,
                });
            }
            // Reject known scalar tags with wrong lengths; skip unknown future tags.
            TAG_PAN_ID | TAG_EXTENDED_PAN_ID | TAG_EXT_ADDR | TAG_CHANNEL | TAG_NWK_UPDATE_ID
            | TAG_NWK_KEY | TAG_NWK_KEY_SEQ | TAG_OUTGOING_NWK_FC | TAG_TC_LINK_KEY
            | TAG_OUTGOING_APS_FC => return Err(NvError::BackendError),
            _ => {}
        }
    }

    Ok(CoordinatorSnapshot {
        pan_id: pan_id.ok_or(NvError::BackendError)?,
        extended_pan_id: extended_pan_id.ok_or(NvError::BackendError)?,
        ext_addr: ext_addr.ok_or(NvError::BackendError)?,
        channel: channel.ok_or(NvError::BackendError)?,
        nwk_update_id,
        network_key: *network_key.ok_or(NvError::BackendError)?,
        network_key_seq_num,
        outgoing_nwk_fc: outgoing_nwk_fc.ok_or(NvError::BackendError)?,
        tc_link_key: *tc_link_key.ok_or(NvError::BackendError)?,
        outgoing_aps_fc: outgoing_aps_fc.ok_or(NvError::BackendError)?,
        devices,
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
}
