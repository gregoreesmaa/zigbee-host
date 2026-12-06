//! Pure-Rust `#![no_std]` IEEE 802.15.4-2015 MAC, AES-128-CCM*, CRC, and
//! OpenThread Multi-IID Spinel / HDLC-Lite protocol core.

#![cfg_attr(not(feature = "std"), no_std)]
#![forbid(unsafe_code)]

pub mod aes_ccm;
pub mod crc;
pub mod frame;
pub mod spinel;
