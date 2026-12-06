//! Deterministic `no_std` + `alloc` ordered map alias for internal integer-keyed tables.
//!
//! Uses [`alloc::collections::BTreeMap`] for zero extra crate dependencies, `#![no_std]`
//! compatibility (ESP32-S3 / embedded targets), and deterministic iteration order.

use alloc::collections::BTreeMap;

pub(crate) type FxHashMap<K, V> = BTreeMap<K, V>;
