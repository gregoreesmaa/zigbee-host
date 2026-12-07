//! Clean-room `#![no_std]` + `alloc` Zigbee 3.0 Network Co-Processor (NCP)
//! wiring [`zigbee_znp::ZnpServer`] (Z-Stack 3.x.0 MT serial protocol on the
//! host side) to [`zigbee_host::ZigbeeHost`] (OpenThread Multi-IID Spinel
//! `IID 1` on the radio side).
//!
//! All core NCP logic in [`ncp`] is 100% safe Rust. Unsafe code is strictly
//! confined to the optional C ABI module [`ffi`] (enabled via the `ffi` feature).

#![no_std]
#![cfg_attr(not(feature = "ffi"), forbid(unsafe_code))]
#![cfg_attr(feature = "ffi", deny(unsafe_code))]

extern crate alloc;
#[cfg(test)]
extern crate std;

pub mod ncp;
pub(crate) mod zstack_mt_swra198;

#[cfg(feature = "ffi")]
#[allow(unsafe_code)]
pub mod ffi;

pub use ncp::ZigbeeNcp;
