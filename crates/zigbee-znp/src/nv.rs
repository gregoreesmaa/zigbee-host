//! Non-volatile (NV) parameter storage abstraction for ZNP.
//!
//! Supports both legacy OSAL NV items (mapped to `sys_id = 0x00, sub_id = 0x0000`)
//! and Z-Stack 3.x extended NV items keyed by `(sys_id, item_id, sub_id)`.

use alloc::collections::BTreeMap;
use alloc::vec::Vec;
use core::fmt;

use zeroize::Zeroize;

// ---------------------------------------------------------------------------
// Extended NV System IDs
// ---------------------------------------------------------------------------

/// Legacy OSAL NV system ID.
pub const NV_SYS_ID_OSAL: u8 = 0x00;
/// Z-Stack 3.x extended NV system ID.
pub const NV_SYS_ID_ZSTACK: u8 = 0x01;
/// Default sub-ID for legacy OSAL NV items.
pub const NV_OSAL_SUB_ID: u16 = 0x0000;

// ---------------------------------------------------------------------------
// Well-known legacy OSAL NV item IDs (sys_id = 0x00, sub_id = 0x0000)
// ---------------------------------------------------------------------------

/// 64-bit IEEE extended address (8 bytes, LE).
pub const NV_EXTADDR: u16 = 0x0001;
/// Boot counter (2 bytes, LE).
pub const NV_BOOTCOUNTER: u16 = 0x0002;
/// Startup option bitmask (1 byte: bit 0 = clear config, bit 1 = clear state).
pub const NV_STARTUP_OPTION: u16 = 0x0003;
/// Network Information Base (NIB) blob.
pub const NV_NIB: u16 = 0x0021;
/// Legacy associated device list.
pub const NV_DEVICE_LIST: u16 = 0x0022;
/// Legacy address manager table.
pub const NV_ADDRMGR: u16 = 0x0023;
/// Default end-device poll rate.
pub const NV_POLLRATE: u16 = 0x0024;
/// 64-bit extended PAN ID (8 bytes, LE).
pub const NV_EXTENDED_PAN_ID: u16 = 0x002D;
/// Active network key descriptor (`keySeqNum(1) + key(16)` = 17 bytes).
pub const NV_NWK_ACTIVE_KEY_INFO: u16 = 0x003A;
/// Alternate network key descriptor (`keySeqNum(1) + key(16)` = 17 bytes).
pub const NV_NWK_ALTERN_KEY_INFO: u16 = 0x003B;
/// APS use extended PAN ID (8 bytes, LE).
pub const NV_APS_USE_EXT_PANID: u16 = 0x0047;
/// APS allow insecure join flag (1 byte).
pub const NV_APS_USE_INSECURE_JOIN: u16 = 0x0048;
/// Legacy APS link key table (2-byte LE count header + 64 entries × 5 B = 322 bytes).
pub const NV_APS_LINK_KEY_TABLE: u16 = 0x004C;
/// BDB node-is-on-a-network flag (1 byte).
pub const NV_BDBNODEISONANETWORK: u16 = 0x0055;
/// Host-managed Z-Stack 3.x configuration sentinel (`ZCD_NV_ZNP_HAS_CONFIGURED_ZSTACK3`).
pub const NV_ZNP_HAS_CONFIGURED_ZSTACK3: u16 = 0x0060;
/// Security level (1 byte, typically `0x05`).
pub const NV_SECURITY_LEVEL: u16 = 0x0061;
/// Preconfigured 128-bit network key (16 bytes).
pub const NV_PRECFGKEY: u16 = 0x0062;
/// Enable preconfigured key distribution (1 byte).
pub const NV_PRECFGKEYS_ENABLE: u16 = 0x0063;
/// Use default Trust Center link key (1 byte).
pub const NV_USE_DEFAULT_TCLK: u16 = 0x006D;
/// Legacy active network key + frame counter (`keySeqNum(1) + key(16) + fc(4)` = 21 bytes unaligned).
pub const NV_NWKKEY: u16 = 0x0082;
/// 16-bit PAN ID (2 bytes, LE).
pub const NV_PANID: u16 = 0x0083;
/// 32-bit IEEE 802.15.4 channel bitmask (4 bytes, LE).
pub const NV_CHANLIST: u16 = 0x0084;
/// Logical device type (1 byte: `0x00` Coordinator, `0x01` Router, `0x02` End Device).
pub const NV_LOGICAL_TYPE: u16 = 0x0087;
/// Enable direct ZDO callbacks to host (1 byte).
pub const NV_ZDO_DIRECT_CB: u16 = 0x008F;
/// Trust Center link key random seed (16 bytes, Z-Stack 3.x `ZCD_NV_TCLK_SEED`).
pub const NV_TCLK_SEED: u16 = 0x0101;
/// Host-managed Z-Stack 1.2 configuration sentinel.
pub const NV_ZNP_HAS_CONFIGURED_ZSTACK1: u16 = 0x0F00;

// ---------------------------------------------------------------------------
// Well-known Z-Stack 3.x extended NV item IDs (sys_id = 0x01)
// ---------------------------------------------------------------------------

/// Legacy ZNP items table (`sys_id = 0x01`).
pub const EX_LEGACY_ZNP: u16 = 0x0000;
/// Extended address manager table (`sys_id = 0x01`).
pub const EX_ADDRMGR: u16 = 0x0001;
/// Extended binding table (`sys_id = 0x01`).
pub const EX_BINDING_TABLE: u16 = 0x0002;
/// Extended device list (`sys_id = 0x01`).
pub const EX_DEVICE_LIST: u16 = 0x0003;
/// Trust Center link key table (`sys_id = 0x01`).
pub const EX_TCLK_TABLE: u16 = 0x0004;
/// Trust Center install code table (`sys_id = 0x01`).
pub const EX_TCLK_IC_TABLE: u16 = 0x0005;
/// APS key data table (`sys_id = 0x01`).
pub const EX_APS_KEY_DATA_TABLE: u16 = 0x0006;
/// Network security material table (`sys_id = 0x01`).
pub const EX_NWK_SEC_MATERIAL_TABLE: u16 = 0x0007;

/// Persistent or in-memory key-value store backing ZNP NV commands.
pub trait NvStore {
    /// Fetch the full byte value for `(sys_id, item_id, sub_id)`, if present.
    fn get(&self, sys_id: u8, item_id: u16, sub_id: u16) -> Option<Vec<u8>>;

    /// Copy up to `out.len()` bytes of `(sys_id, item_id, sub_id)` into `out`,
    /// returning the full stored byte length if present.
    fn get_into(&self, sys_id: u8, item_id: u16, sub_id: u16, out: &mut [u8]) -> Option<usize> {
        let mut data = self.get(sys_id, item_id, sub_id)?;
        let total_len = data.len();
        let n = total_len.min(out.len());
        out[..n].copy_from_slice(&data[..n]);
        data.as_mut_slice().zeroize();
        Some(total_len)
    }

    /// Insert or replace `(sys_id, item_id, sub_id)` with `value`.
    fn set(&mut self, sys_id: u8, item_id: u16, sub_id: u16, value: &[u8]);

    /// Fallible insert or replace of `(sys_id, item_id, sub_id)` with `value`.
    ///
    /// Returns `true` when the backing store persisted the write, or `false` on
    /// write failure so security-critical callers (e.g. monotonic frame counters)
    /// can avoid advancing persisted watermarks on storage errors.
    fn try_set(&mut self, sys_id: u8, item_id: u16, sub_id: u16, value: &[u8]) -> bool {
        self.set(sys_id, item_id, sub_id, value);
        true
    }

    /// Delete `(sys_id, item_id, sub_id)`, returning `true` if it existed.
    fn delete(&mut self, sys_id: u8, item_id: u16, sub_id: u16) -> bool;

    /// Return the byte length of `(sys_id, item_id, sub_id)`, if present.
    fn len(&self, sys_id: u8, item_id: u16, sub_id: u16) -> Option<usize>;

    /// Fallible byte length lookup for `(sys_id, item_id, sub_id)`.
    ///
    /// Returns `Ok(Some(len))` when present, `Ok(None)` when definitely absent,
    /// or `Err(())` on transient storage/I/O errors so mutating commands can
    /// fail closed rather than treating an I/O error as "not found".
    fn try_len(&self, sys_id: u8, item_id: u16, sub_id: u16) -> Result<Option<usize>, ()> {
        Ok(self.len(sys_id, item_id, sub_id))
    }

    /// Return `true` if `(sys_id, item_id, sub_id)` exists in the store.
    fn exists(&self, sys_id: u8, item_id: u16, sub_id: u16) -> bool {
        self.len(sys_id, item_id, sub_id).is_some()
    }

    /// Convenience getter for legacy OSAL NV items (`sys_id = 0x00, sub_id = 0x0000`).
    fn get_osal(&self, item_id: u16) -> Option<Vec<u8>> {
        self.get(NV_SYS_ID_OSAL, item_id, NV_OSAL_SUB_ID)
    }

    /// Convenience setter for legacy OSAL NV items (`sys_id = 0x00, sub_id = 0x0000`).
    fn set_osal(&mut self, item_id: u16, value: &[u8]) {
        self.set(NV_SYS_ID_OSAL, item_id, NV_OSAL_SUB_ID, value);
    }

    /// Convenience deleter for legacy OSAL NV items (`sys_id = 0x00, sub_id = 0x0000`).
    fn delete_osal(&mut self, item_id: u16) -> bool {
        self.delete(NV_SYS_ID_OSAL, item_id, NV_OSAL_SUB_ID)
    }

    /// Convenience length lookup for legacy OSAL NV items (`sys_id = 0x00, sub_id = 0x0000`).
    fn len_osal(&self, item_id: u16) -> Option<usize> {
        self.len(NV_SYS_ID_OSAL, item_id, NV_OSAL_SUB_ID)
    }
}

/// Pack `(sys_id, item_id, sub_id)` into a single 64-bit NV key.
#[inline]
pub const fn pack_key(sys_id: u8, item_id: u16, sub_id: u16) -> u64 {
    ((sys_id as u64) << 32) | ((item_id as u64) << 16) | (sub_id as u64)
}

#[inline]
const fn unpack_key(key: u64) -> (u8, u16, u16) {
    (
        ((key >> 32) & 0xFF) as u8,
        ((key >> 16) & 0xFFFF) as u16,
        (key & 0xFFFF) as u16,
    )
}

/// Pure-Rust `BTreeMap`-backed [`NvStore`] implementation.
#[derive(Clone, Default, PartialEq, Eq)]
pub struct InMemoryNvStore {
    entries: BTreeMap<u64, Vec<u8>>,
}

impl fmt::Debug for InMemoryNvStore {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("InMemoryNvStore")
            .field("entry_count", &self.entries.len())
            .finish()
    }
}

impl Drop for InMemoryNvStore {
    fn drop(&mut self) {
        for v in self.entries.values_mut() {
            v.as_mut_slice().zeroize();
        }
    }
}

impl InMemoryNvStore {
    /// Create an empty in-memory NV store.
    pub fn new() -> Self {
        Self {
            entries: BTreeMap::new(),
        }
    }

    /// Return the total number of stored NV entries.
    pub fn entry_count(&self) -> usize {
        self.entries.len()
    }

    /// Remove all entries from the store, zeroizing stored byte buffers.
    pub fn clear(&mut self) {
        for v in self.entries.values_mut() {
            v.as_mut_slice().zeroize();
        }
        self.entries.clear();
    }

    /// Iterate over all `(sys_id, item_id, sub_id)` entries and their byte slices.
    pub fn iter(&self) -> impl Iterator<Item = ((u8, u16, u16), &[u8])> {
        self.entries
            .iter()
            .map(|(&k, v)| (unpack_key(k), v.as_slice()))
    }
}

impl NvStore for InMemoryNvStore {
    fn get(&self, sys_id: u8, item_id: u16, sub_id: u16) -> Option<Vec<u8>> {
        self.entries
            .get(&pack_key(sys_id, item_id, sub_id))
            .cloned()
    }

    fn get_into(&self, sys_id: u8, item_id: u16, sub_id: u16, out: &mut [u8]) -> Option<usize> {
        let data = self.entries.get(&pack_key(sys_id, item_id, sub_id))?;
        let n = data.len().min(out.len());
        out[..n].copy_from_slice(&data[..n]);
        Some(data.len())
    }

    fn set(&mut self, sys_id: u8, item_id: u16, sub_id: u16, value: &[u8]) {
        self.entries
            .entry(pack_key(sys_id, item_id, sub_id))
            .and_modify(|v| {
                v.as_mut_slice().zeroize();
                v.clear();
                v.extend_from_slice(value);
            })
            .or_insert_with(|| value.to_vec());
    }

    fn delete(&mut self, sys_id: u8, item_id: u16, sub_id: u16) -> bool {
        if let Some(mut v) = self.entries.remove(&pack_key(sys_id, item_id, sub_id)) {
            v.as_mut_slice().zeroize();
            true
        } else {
            false
        }
    }

    fn len(&self, sys_id: u8, item_id: u16, sub_id: u16) -> Option<usize> {
        self.entries
            .get(&pack_key(sys_id, item_id, sub_id))
            .map(Vec::len)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn osal_and_extended_namespaces_are_distinct() {
        let mut store = InMemoryNvStore::new();
        store.set_osal(NV_PANID, &[0x62, 0x1A]);
        store.set(NV_SYS_ID_ZSTACK, EX_TCLK_TABLE, 0x0001, &[0xAA; 16]);

        assert_eq!(store.get_osal(NV_PANID).as_deref(), Some(&[0x62, 0x1A][..]));
        assert_eq!(store.len_osal(NV_PANID), Some(2));
        assert_eq!(store.len(NV_SYS_ID_ZSTACK, EX_TCLK_TABLE, 0x0001), Some(16));
        assert_eq!(store.len(NV_SYS_ID_ZSTACK, NV_PANID, 0), None);
        assert_eq!(store.entry_count(), 2);

        assert!(store.delete_osal(NV_PANID));
        assert!(!store.delete_osal(NV_PANID));
        assert_eq!(store.get_osal(NV_PANID), None);
    }

    #[test]
    fn get_into_and_iter_roundtrip() {
        let mut store = InMemoryNvStore::new();
        store.set(NV_SYS_ID_ZSTACK, EX_TCLK_TABLE, 0x0042, &[1, 2, 3, 4, 5]);

        let mut small = [0u8; 3];
        assert_eq!(
            store.get_into(NV_SYS_ID_ZSTACK, EX_TCLK_TABLE, 0x0042, &mut small),
            Some(5)
        );
        assert_eq!(small, [1, 2, 3]);

        // Overwrite in place (reuses capacity) and verify updated value.
        store.set(NV_SYS_ID_ZSTACK, EX_TCLK_TABLE, 0x0042, &[9, 8]);
        let mut exact = [0u8; 4];
        assert_eq!(
            store.get_into(NV_SYS_ID_ZSTACK, EX_TCLK_TABLE, 0x0042, &mut exact),
            Some(2)
        );
        assert_eq!(&exact[..2], &[9, 8]);

        let items: Vec<_> = store.iter().collect();
        assert_eq!(
            items,
            alloc::vec![((NV_SYS_ID_ZSTACK, EX_TCLK_TABLE, 0x0042), &[9u8, 8][..])]
        );
    }

    #[test]
    fn debug_redacts_values_and_clear_delete_overwrite_work() {
        let mut store = InMemoryNvStore::new();
        let secret = [0xDE, 0xAD, 0xBE, 0xEF, 0x42, 0x99];
        store.set_osal(NV_PRECFGKEY, &secret);

        let dbg = alloc::format!("{store:?}");
        assert_eq!(dbg, "InMemoryNvStore { entry_count: 1 }");
        assert!(!dbg.contains("222"));
        assert!(!dbg.contains("173"));

        store.set_osal(NV_PRECFGKEY, &[0x11, 0x22]);
        assert_eq!(
            store.get_osal(NV_PRECFGKEY).as_deref(),
            Some(&[0x11, 0x22][..])
        );

        assert!(store.delete_osal(NV_PRECFGKEY));
        assert_eq!(store.entry_count(), 0);

        store.set_osal(NV_PANID, &[0x62, 0x1A]);
        store.clear();
        assert_eq!(store.entry_count(), 0);
        assert_eq!(
            alloc::format!("{store:?}"),
            "InMemoryNvStore { entry_count: 0 }"
        );
    }
}
