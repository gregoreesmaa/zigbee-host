## Summary
Briefly describe what this PR changes and why.

## Specification & Interop Notes
- **Spec section(s) implemented/updated:** (e.g., `Zigbee PRO 05-3474-23 §...`, `BDB 13-0402 §...`, `Z-Stack 3.x.0 MT ...`, or N/A)
- **COTS device(s) / host(s) tested:** (e.g., Zigbee2MQTT, ZHA, IKEA/Aqara/Hue devices, or unit/e2e tests only)

## Checklist
- [ ] **Clean-room:** Zero proprietary vendor SDK code, headers, or binary blobs introduced.
- [ ] **Spec-first:** Implementation follows the public spec; any intentional COTS/host accommodation is marked with an explicit `// EDGE-CASE:` comment and rationale.
- [ ] **Safety:** `#![forbid(unsafe_code)]` preserved in protocol crates (any FFI `unsafe` has a `// SAFETY:` comment).
- [ ] **Tests:** Added/updated unit or integration tests covering both the spec path and edge cases.
- [ ] **CI checks pass locally:**
  - `cargo fmt --all -- --check`
  - `cargo clippy --workspace --all-targets -- -D warnings`
  - `cargo clippy -p zigbee-ncp --features std --all-targets -- -D warnings`
  - `cargo test --workspace`
  - `cargo check --no-default-features` (and `thumbv8m.main-none-eabihf` cross-check)
