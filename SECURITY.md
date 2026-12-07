# Security Policy

`zigbee-host` implements cryptographic framing, Trust Center key management, and network admission for Zigbee 3.0 networks. Security regressions in a Zigbee coordinator can expose an entire smart-home mesh to spoofing, replay, or key extraction; we treat all cryptographic and protocol-security invariants as strict requirements.

---

## Cryptographic & Protocol Invariants

The following invariants are enforced across the workspace and covered by automated tests:

1. **Constant-Time AES-128-CCM\*:**
   - All NWK and APS encryption/authentication uses the RustCrypto `aes` crate (constant-time software implementation with the `zeroize` feature enabled) in `ieee802154-core::aes_ccm`.
   - Authentication tags (MIC-32) and BDB `Verify-Key` / `Confirm-Key` AES-MMO-128 hashes are compared strictly in constant time via `subtle::ConstantTimeEq`.

2. **Secret Zeroization (`zeroize`):**
   - Network keys, Trust Center Link Keys (TCLK), install-code-derived keys, Green Power keys (`gp_keys`), key-transport/key-load derived keys, and intermediate plaintext/MMO hash buffers are explicitly zeroized on drop or scope exit via `zeroize::Zeroize` / `Zeroizing`.

3. **Strict Monotonic Frame Counters (Replay Protection):**
   - Outbound NWK and APS frame counters are strictly monotonic and never reused with the same key.
   - Inbound per-device NWK, APS, and Green Power (`GpReplayTable`) frame counters are strictly enforced and persisted to reject replayed or stale frames.

4. **Crash-Safe `+1024` Frame Counter Jump on Restore:**
   - When restoring persisted coordinator state from non-volatile storage (`CoordinatorSnapshot`), the outgoing NWK frame counter advances by `SNAPSHOT_FC_SAFETY_JUMP` (`+1024`) to guarantee nonce uniqueness across unexpected power loss or flash write coalescing (including the 30-minute `rx_fc_dirty` flush cadence used to cut embedded NOR flash wear by ~30×).

5. **Broadcast `Verify-Key` Rejection:**
   - Unauthenticated or broadcast APS `Verify-Key` commands are unconditionally rejected; key verification must be unicast to the Trust Center and match the expected constant-time MMO-128 hash for the device's IEEE address and link key.

6. **Authenticated Trust Center Rejoin & Per-Device Link Keys:**
   - Trust Center rejoin requires valid cryptographic authentication rather than blind unencrypted key distribution.
   - Supports BDB 3.0 per-device Trust Center Link Key exchange (`Request-Key` -> `Transport-Key` -> `Verify-Key` -> `Confirm-Key`) and install-code-derived link keys (`CRC-16` validated + `AES-MMO-128`), with optional CSPRNG seed injection (`tclk_seed_32` in `zigbee_ncp_create`).

7. **Memory Safety:**
   - `ieee802154-core`, `zigbee-host`, and `zigbee-znp` compile with `#![forbid(unsafe_code)]`.
   - `zigbee-ncp` restricts `unsafe` strictly to the `ffi` C ABI boundary, validating null pointers and slice bounds before constructing Rust references.

---

## Reporting a Vulnerability

**Please do NOT open a public GitHub issue for suspected security vulnerabilities.**

Instead, report vulnerabilities privately using **GitHub Private Vulnerability Reporting**:

1. Navigate to the repository's **Security** tab: `https://github.com/gregoreesmaa/zigbee-host/security/advisories/new`
2. Provide:
   - A clear description of the vulnerability and affected crate(s) / version(s).
   - Steps to reproduce, proof-of-concept frame hex, or failing unit test.
   - Impact assessment (e.g., nonce reuse, auth bypass, DoS/panic on malformed frame, FFI UB).

### What to Expect

- **Acknowledgement:** Within 72 hours of submission.
- **Triage & Fix:** We will work with you to validate the issue, develop a fix with regression tests, and coordinate disclosure once a patched release is available.
- **Credit:** Reporters will be credited in the security advisory and release notes unless they prefer to remain anonymous.
