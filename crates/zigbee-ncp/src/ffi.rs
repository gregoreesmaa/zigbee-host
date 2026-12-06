//! C FFI (`extern "C"`) bindings for `zigbee-ncp`.
//!
//! Matches `include/zigbee_ncp_ffi.h` exactly. This is the ONLY module in
//! `zigbee-ncp` that uses `unsafe`.

use alloc::boxed::Box;
use alloc::vec;
use alloc::vec::Vec;
use core::ffi::c_void;
use core::slice;

#[cfg(feature = "ffi-nv-fallback")]
use zigbee_znp::InMemoryNvStore;
use zigbee_znp::NvStore;

use crate::ncp::ZigbeeNcp;

/// Maximum buffer size when reading an NV item whose `len` callback is not supplied.
const DEFAULT_NV_READ_CAP: usize = 512;

/// Outbound frame transmission callback (`zigbee_ncp_tx_fn`).
pub type ZigbeeNcpTxFn =
    Option<unsafe extern "C" fn(data: *const u8, len: usize, ctx: *mut c_void)>;

/// Non-volatile storage vtable (`zigbee_ncp_nv_vtable_t`).
#[repr(C)]
#[derive(Clone, Copy)]
pub struct ZigbeeNcpNvVtable {
    pub ctx: *mut c_void,
    pub get: Option<
        unsafe extern "C" fn(
            ctx: *mut c_void,
            sys_id: u8,
            item_id: u16,
            sub_id: u16,
            out_buf: *mut u8,
            buf_cap: usize,
        ) -> i32,
    >,
    pub set: Option<
        unsafe extern "C" fn(
            ctx: *mut c_void,
            sys_id: u8,
            item_id: u16,
            sub_id: u16,
            data: *const u8,
            len: usize,
        ) -> i32,
    >,
    pub del: Option<
        unsafe extern "C" fn(ctx: *mut c_void, sys_id: u8, item_id: u16, sub_id: u16) -> i32,
    >,
    pub len: Option<
        unsafe extern "C" fn(ctx: *mut c_void, sys_id: u8, item_id: u16, sub_id: u16) -> i32,
    >,
}

/// [`NvStore`] adapter backed by a C vtable, with optional fallback to
/// [`InMemoryNvStore`] (when feature `ffi-nv-fallback` is enabled) if both
/// `get` and `set` function pointers are `NULL`.
pub struct FfiNvStore {
    vtable: ZigbeeNcpNvVtable,
    #[cfg(feature = "ffi-nv-fallback")]
    fallback: Option<InMemoryNvStore>,
}

impl FfiNvStore {
    fn new(vtable: ZigbeeNcpNvVtable) -> Self {
        #[cfg(feature = "ffi-nv-fallback")]
        let fallback = if vtable.get.is_none() && vtable.set.is_none() {
            Some(InMemoryNvStore::new())
        } else {
            None
        };
        Self {
            vtable,
            #[cfg(feature = "ffi-nv-fallback")]
            fallback,
        }
    }
}

impl NvStore for FfiNvStore {
    fn get(&self, sys_id: u8, item_id: u16, sub_id: u16) -> Option<Vec<u8>> {
        #[cfg(feature = "ffi-nv-fallback")]
        if let Some(ref mem) = self.fallback {
            return mem.get(sys_id, item_id, sub_id);
        }
        let get_fn = self.vtable.get?;
        let cap = if let Some(len_fn) = self.vtable.len {
            // SAFETY: Caller guarantees `vtable.len` and `vtable.ctx` are valid.
            let n = unsafe { len_fn(self.vtable.ctx, sys_id, item_id, sub_id) };
            if n < 0 {
                return None;
            }
            (n as usize).max(1)
        } else {
            DEFAULT_NV_READ_CAP
        };
        let mut buf = vec![0u8; cap];
        // SAFETY: `buf` is valid for `cap` writable bytes; caller guarantees
        // `vtable.get` respects `buf_cap` and `vtable.ctx` outlives the handle.
        let n = unsafe {
            get_fn(
                self.vtable.ctx,
                sys_id,
                item_id,
                sub_id,
                buf.as_mut_ptr(),
                buf.len(),
            )
        };
        if n < 0 {
            return None;
        }
        let written = (n as usize).min(buf.len());
        buf.truncate(written);
        Some(buf)
    }

    fn get_into(&self, sys_id: u8, item_id: u16, sub_id: u16, out: &mut [u8]) -> Option<usize> {
        #[cfg(feature = "ffi-nv-fallback")]
        if let Some(ref mem) = self.fallback {
            return mem.get_into(sys_id, item_id, sub_id, out);
        }
        let get_fn = self.vtable.get?;
        // SAFETY: `out` is valid for `out.len()` writable bytes; caller guarantees
        // `vtable.get` respects `buf_cap` and `vtable.ctx` outlives the handle.
        let n = unsafe {
            get_fn(
                self.vtable.ctx,
                sys_id,
                item_id,
                sub_id,
                out.as_mut_ptr(),
                out.len(),
            )
        };
        if n < 0 {
            return None;
        }
        Some(n as usize)
    }

    fn set(&mut self, sys_id: u8, item_id: u16, sub_id: u16, value: &[u8]) {
        #[cfg(feature = "ffi-nv-fallback")]
        if let Some(ref mut mem) = self.fallback {
            mem.set(sys_id, item_id, sub_id, value);
            return;
        }
        if let Some(set_fn) = self.vtable.set {
            // SAFETY: `value` is valid for `value.len()` readable bytes.
            let _ = unsafe {
                set_fn(
                    self.vtable.ctx,
                    sys_id,
                    item_id,
                    sub_id,
                    value.as_ptr(),
                    value.len(),
                )
            };
        }
    }

    fn delete(&mut self, sys_id: u8, item_id: u16, sub_id: u16) -> bool {
        #[cfg(feature = "ffi-nv-fallback")]
        if let Some(ref mut mem) = self.fallback {
            return mem.delete(sys_id, item_id, sub_id);
        }
        if let Some(del_fn) = self.vtable.del {
            // SAFETY: Caller guarantees `vtable.del` and `vtable.ctx` are valid.
            let rc = unsafe { del_fn(self.vtable.ctx, sys_id, item_id, sub_id) };
            rc > 0
        } else {
            false
        }
    }

    fn len(&self, sys_id: u8, item_id: u16, sub_id: u16) -> Option<usize> {
        #[cfg(feature = "ffi-nv-fallback")]
        if let Some(ref mem) = self.fallback {
            return mem.len(sys_id, item_id, sub_id);
        }
        if let Some(len_fn) = self.vtable.len {
            // SAFETY: Caller guarantees `vtable.len` and `vtable.ctx` are valid.
            let n = unsafe { len_fn(self.vtable.ctx, sys_id, item_id, sub_id) };
            if n >= 0 {
                Some(n as usize)
            } else {
                None
            }
        } else {
            // Fallback: probe via `get` if `len` was not supplied.
            let get_fn = self.vtable.get?;
            let mut buf = vec![0u8; DEFAULT_NV_READ_CAP];
            let n = unsafe {
                get_fn(
                    self.vtable.ctx,
                    sys_id,
                    item_id,
                    sub_id,
                    buf.as_mut_ptr(),
                    buf.len(),
                )
            };
            if n >= 0 {
                Some((n as usize).min(buf.len()))
            } else {
                None
            }
        }
    }
}

/// Opaque handle exposed to C callers as `ZigbeeNcpHandle*`.
pub struct ZigbeeNcpHandle {
    ncp: ZigbeeNcp<FfiNvStore>,
    znp_tx_cb: ZigbeeNcpTxFn,
    znp_tx_ctx: *mut c_void,
    spinel_tx_cb: ZigbeeNcpTxFn,
    spinel_tx_ctx: *mut c_void,
}

impl ZigbeeNcpHandle {
    fn flush_outputs(&mut self) {
        let znp_cb = self.znp_tx_cb;
        let znp_ctx = self.znp_tx_ctx;
        self.ncp.drain_znp_tx_with(|frame| {
            if let Some(cb) = znp_cb {
                // SAFETY: `frame` is valid for `frame.len()` bytes during callback.
                unsafe { cb(frame.as_ptr(), frame.len(), znp_ctx) };
            }
        });

        let spinel_cb = self.spinel_tx_cb;
        let spinel_ctx = self.spinel_tx_ctx;
        self.ncp.drain_spinel_tx_with(|frame| {
            if let Some(cb) = spinel_cb {
                // SAFETY: `frame` is valid for `frame.len()` bytes during callback.
                unsafe { cb(frame.as_ptr(), frame.len(), spinel_ctx) };
            }
        });
    }
}

/// Create a new Zigbee 3.0 NCP instance.
///
/// # Safety
/// - If `tclk_seed_32` is non-null, it must point to 32 readable bytes.
/// - Any non-null function pointers and context pointers in `nv`, `znp_tx_cb`,
///   and `spinel_tx_cb` must remain valid until `zigbee_ncp_destroy` is called.
#[no_mangle]
pub unsafe extern "C" fn zigbee_ncp_create(
    coordinator_ieee: u64,
    tclk_seed_32: *const u8,
    nv: ZigbeeNcpNvVtable,
    znp_tx_cb: ZigbeeNcpTxFn,
    znp_tx_ctx: *mut c_void,
    spinel_tx_cb: ZigbeeNcpTxFn,
    spinel_tx_ctx: *mut c_void,
) -> *mut ZigbeeNcpHandle {
    let seed = if tclk_seed_32.is_null() {
        None
    } else {
        // SAFETY: Caller guarantees `tclk_seed_32` points to 32 readable bytes.
        let s = unsafe { slice::from_raw_parts(tclk_seed_32, 32) };
        let mut arr = [0u8; 32];
        arr.copy_from_slice(s);
        Some(arr)
    };

    let store = FfiNvStore::new(nv);
    let ncp = ZigbeeNcp::new(store, coordinator_ieee, seed);
    let handle = Box::new(ZigbeeNcpHandle {
        ncp,
        znp_tx_cb,
        znp_tx_ctx,
        spinel_tx_cb,
        spinel_tx_ctx,
    });
    Box::into_raw(handle)
}

/// Destroy a Zigbee 3.0 NCP instance created by [`zigbee_ncp_create`].
///
/// # Safety
/// `handle` must be either `NULL` or a pointer returned by [`zigbee_ncp_create`]
/// that has not already been destroyed.
#[no_mangle]
pub unsafe extern "C" fn zigbee_ncp_destroy(handle: *mut ZigbeeNcpHandle) {
    if !handle.is_null() {
        // SAFETY: `handle` was created via `Box::into_raw` in `zigbee_ncp_create`.
        drop(unsafe { Box::from_raw(handle) });
    }
}

/// Feed raw serial bytes from the ZNP host into the NCP.
///
/// # Safety
/// - `handle` must be `NULL` or a valid pointer from [`zigbee_ncp_create`].
/// - If `len > 0`, `data` must point to `len` readable bytes.
#[no_mangle]
pub unsafe extern "C" fn zigbee_ncp_feed_znp_bytes(
    handle: *mut ZigbeeNcpHandle,
    data: *const u8,
    len: usize,
    now_us: u64,
) {
    if handle.is_null() || (len > 0 && data.is_null()) {
        return;
    }
    // SAFETY: Non-null handle and valid slice for `len` bytes.
    let h = unsafe { &mut *handle };
    let bytes = if len == 0 {
        &[]
    } else {
        unsafe { slice::from_raw_parts(data, len) }
    };
    h.ncp.feed_znp_bytes(bytes, now_us);
    h.flush_outputs();
}

/// Feed one decoded Spinel `IID 1` frame from the MG24 RCP into the NCP.
///
/// # Safety
/// - `handle` must be `NULL` or a valid pointer from [`zigbee_ncp_create`].
/// - If `len > 0`, `frame` must point to `len` readable bytes.
#[no_mangle]
pub unsafe extern "C" fn zigbee_ncp_feed_spinel_frame(
    handle: *mut ZigbeeNcpHandle,
    frame: *const u8,
    len: usize,
    now_us: u64,
) {
    if handle.is_null() || (len > 0 && frame.is_null()) {
        return;
    }
    // SAFETY: Non-null handle and valid slice for `len` bytes.
    let h = unsafe { &mut *handle };
    let bytes = if len == 0 {
        &[]
    } else {
        unsafe { slice::from_raw_parts(frame, len) }
    };
    let _ = h.ncp.feed_spinel_frame(bytes, now_us);
    h.flush_outputs();
}

/// Advance periodic NCP timers to `now_us`.
///
/// # Safety
/// `handle` must be `NULL` or a valid pointer from [`zigbee_ncp_create`].
#[no_mangle]
pub unsafe extern "C" fn zigbee_ncp_tick(handle: *mut ZigbeeNcpHandle, now_us: u64) {
    if handle.is_null() {
        return;
    }
    // SAFETY: Non-null handle from `zigbee_ncp_create`.
    let h = unsafe { &mut *handle };
    h.ncp.tick(now_us);
    h.flush_outputs();
}

/// Notify the NCP that the USB/serial host disconnected.
///
/// # Safety
/// `handle` must be `NULL` or a valid pointer from [`zigbee_ncp_create`].
#[no_mangle]
pub unsafe extern "C" fn zigbee_ncp_on_host_disconnect(handle: *mut ZigbeeNcpHandle) {
    if handle.is_null() {
        return;
    }
    // SAFETY: Non-null handle from `zigbee_ncp_create`.
    let h = unsafe { &mut *handle };
    h.ncp.on_host_disconnect();
}

/// Enable or disable OpenThread `StreamRaw` TX metadata framing on outbound
/// Spinel `IID 1` `PROP_STREAM_RAW` frames.
///
/// # Safety
/// `handle` must be `NULL` or a valid pointer from [`zigbee_ncp_create`].
#[no_mangle]
pub unsafe extern "C" fn zigbee_ncp_set_ot_stream_raw_meta(
    handle: *mut ZigbeeNcpHandle,
    enabled: bool,
) {
    if handle.is_null() {
        return;
    }
    // SAFETY: Non-null handle from `zigbee_ncp_create`.
    let h = unsafe { &mut *handle };
    h.ncp.set_ot_stream_raw_meta(enabled);
}
