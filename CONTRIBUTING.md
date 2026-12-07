# Contributing to `zigbee-host`

Thank you for your interest in contributing to `zigbee-host`! This project aims to be a rock-solid, clean-room, `#![no_std]` Zigbee 3.0 coordinator and ZNP NCP stack in Rust.

---

## Core Engineering Rules

### 1. Clean-Room Policy (Zero Vendor SDK Code or Blobs)

`zigbee-host` is a **100% clean-room implementation** derived solely from public specifications:
- IEEE 802.15.4-2015
- Zigbee PRO (`05-3474-23`), Zigbee Base Device Behavior (`13-0402`), & Zigbee Green Power (`14-0563`)
- Zigbee Cluster Library (ZCL)
- Public OpenThread Spinel & Z-Stack Monitor & Test (MT) wire-protocol documentation

**Do NOT** copy, translate, or include code, tables, headers, or binary blobs from proprietary vendor SDKs (e.g., TI Z-Stack, Silicon Labs EmberZNet/Gecko SDK, Espressif closed-source Zigbee SDK, or decompiled firmware).

### 2. Spec-First + Explicit `// EDGE-CASE:` Rule

When fixing a bug or adding interoperability for a real-world COTS device (IKEA, Aqara, Hue, Sonoff, Tuya, etc.):

1. **Implement the specification first.** Cite the exact spec document and section (e.g., `Zigbee PRO 05-3474-23 §4.6.3.2` or `BDB 13-0402 §10.2.5`) in code comments and tests.
2. **Never silently deviate from the spec.** If real-world COTS hardware or a host stack (Zigbee2MQTT / ZHA) requires a deliberate accommodation or defensive fallback, mark it explicitly with an inline `// EDGE-CASE:` comment explaining:
   - What the spec says,
   - Which device/host exhibits the quirk, and
   - Why the accommodation is safe (especially with respect to security invariants).
3. **Add a regression test** covering both the spec-compliant path and the edge case.

### 3. `#![no_std]` and `#![forbid(unsafe_code)]`

- `ieee802154-core`, `zigbee-host`, and `zigbee-znp` **must** compile with `#![no_std]` and `#![forbid(unsafe_code)]`.
- `zigbee-ncp` confines all `unsafe` strictly to the optional `ffi` module (`#![cfg_attr(not(feature = "ffi"), forbid(unsafe_code))]`). Every `unsafe` block must carry a `// SAFETY:` comment.
- Do not introduce `std`-only dependencies into library crates without gating them behind a `std` feature flag.

---

## Local Development & Verification

Before opening a pull request, run the exact checks enforced by CI:

```bash
# 1. Formatting
cargo fmt --all -- --check

# 2. Clippy (workspace + std binary)
cargo clippy --workspace --all-targets -- -D warnings
cargo clippy -p zigbee-ncp --features std --all-targets -- -D warnings

# 3. Full test suite
cargo test --workspace

# 4. no_std verification (host + ARMv8-M cross-check)
cargo check --no-default-features -p ieee802154-core
cargo check --no-default-features -p zigbee-host
cargo check --no-default-features -p zigbee-znp
cargo check --no-default-features -p zigbee-ncp

rustup target add thumbv8m.main-none-eabihf
cargo check --target thumbv8m.main-none-eabihf --no-default-features \
  -p ieee802154-core -p zigbee-host -p zigbee-znp -p zigbee-ncp

# 5. Host release binary
cargo build --release -p zigbee-ncp --features std --bin zigbee-ncp-host
```

---

## Pull Request Process

1. Fork the repository and create a focused branch (`feat/...`, `fix/...`, `spec/...`).
2. Keep commits clean and atomic with descriptive messages.
3. Fill out the [Pull Request Template](.github/PULL_REQUEST_TEMPLATE.md), including spec citations and verification output.
4. For security-sensitive changes (cryptography, frame counters, key exchange, FFI memory safety), see [SECURITY.md](SECURITY.md) for required invariants.

---

## Licensing

By contributing to `zigbee-host`, you agree that your contributions will be dual-licensed under **MIT OR Apache-2.0**, matching the workspace license.
