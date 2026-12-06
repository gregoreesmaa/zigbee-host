# zigbee-host

[![CI](https://github.com/gregoreesmaa/zigbee-host/actions/workflows/ci.yml/badge.svg)](https://github.com/gregoreesmaa/zigbee-host/actions/workflows/ci.yml)
[![License: MIT OR Apache-2.0](https://img.shields.io/badge/license-MIT%20OR%20Apache--2.0-blue.svg)](LICENSE-MIT)
[![Rust 1.88+](https://img.shields.io/badge/rust-1.88%2B-orange.svg)](Cargo.toml)
[![no_std](https://img.shields.io/badge/no__std-compatible-brightgreen.svg)](#workspace-crates)
[![forbid(unsafe_code)](https://img.shields.io/badge/unsafe-forbid%20in%20core-success.svg)](#workspace-crates)

**One clean-room `#![no_std]` Rust Zigbee 3.0 coordinator stack — run it on a host or flash it straight to silicon.**

`zigbee-host` speaks **OpenThread Multi-IID Spinel (`IID 1`)** on the radio side and exposes a clean-room **Z-Stack 3.x.0 ZNP** interface on the controller side, so **stock Zigbee2MQTT (`adapter: zstack`)** and **stock Home Assistant ZHA (`zigpy-znp`)** work out of the box with all 3,500+ community device converters.

---

## Why `zigbee-host` Exists

Until now, running Zigbee 3.0 — especially on a **MultiPAN** radio sharing 802.15.4 airtime with Thread — forced an ugly trade-off:

- **Closed-source vendor NCP blobs** (EmberZNet, TI Z-Stack): battle-tested, but opaque, non-auditable, locked to specific silicon, and awkward to tune for MultiPAN airtime sharing or bursty smart-home scenes.
- **Host-side JS stacks**: open and hackable, but tied to a single controller ecosystem, heavy on runtime overhead, and fragile when a 20-bulb Siri/scene stampede hits a busy mesh.

`zigbee-host` takes a third path: **one auditable, `#![no_std]` Rust Zigbee 3.0 stack that compiles for both targets**:

1. **Host-side daemon (`zigbee-ncp-host`)** — run on a Raspberry Pi, Linux, macOS, or Windows host, bridging a Spinel `IID 1` serial/TCP radio to a ZNP TCP socket (`:6638`) with atomic file-backed NV persistence.
2. **Embedded silicon (`libzigbee_ncp.a`)** — link the exact same Rust crates directly into the Nabu Casa ZBT-2's **ESP32-S3** bridge firmware ([`open-multipan`](https://github.com/gregoreesmaa/open-multipan)), talking Spinel `IID 1` straight to the EFR32MG24 MultiPAN radio over the internal link.

Because the controller interface is standard **Z-Stack 3.x.0 ZNP**, you keep **stock Zigbee2MQTT** or **stock ZHA** — zero forks, zero custom adapter plugins, full access to every community device converter.

---

## Architecture

```mermaid
flowchart TD
    Z2M["Stock Zigbee2MQTT (adapter: zstack)"]
    ZHA["Stock Home Assistant ZHA (zigpy-znp)"]

    subgraph HOST["Path A: Host Daemon (Linux / macOS / Windows)"]
        DAEMON["zigbee-ncp-host (TCP :6638 + atomic FileNvStore)"]
    end

    subgraph EMBED["Path B: Embedded Silicon (ZBT-2 ESP32-S3)"]
        SHIM["esp32s3-zigbee-ncp-shim (libzigbee_ncp.a + C FFI)"]
    end

    subgraph CORE["Shared #![no_std] Rust Core"]
        NCP["zigbee-ncp (ZigbeeNcp)"]
        ZNP["zigbee-znp (Z-Stack 3.x.0 MT / ZNP)"]
        ZHOST["zigbee-host (Zigbee PRO + BDB + StormShaper)"]
        MAC["ieee802154-core (802.15.4 MAC, AES-CCM*, Spinel/HDLC)"]
        NCP --> ZNP
        NCP --> ZHOST
        ZHOST --> MAC
    end

    RCP["EFR32MG24 MultiPAN RCP (OpenThread Spinel)"]
    THREAD["Thread / OTBR (Spinel IID 0)"]

    Z2M -->|"ZNP over TCP"| DAEMON
    ZHA -->|"ZNP over TCP"| DAEMON
    Z2M -->|"ZNP over USB CDC"| SHIM
    ZHA -->|"ZNP over USB CDC"| SHIM

    DAEMON --> NCP
    SHIM --> NCP

    MAC -->|"Spinel IID 1 (Zigbee)"| RCP
    THREAD -->|"Spinel IID 0 (Thread)"| RCP
```

---

## Spec-First + `// EDGE-CASE:` Philosophy

Protocol stacks rot when vendor workarounds get silently tangled into core state machines. `zigbee-host` enforces a strict boundary and implements the full Zigbee 3.0 coordinator stack cleanly from the specifications:

- **IEEE 802.15.4-2015** — MAC framing, association, beacons, indirect TX, AES-128-CCM\*, CRC-16, and OpenThread Multi-IID Spinel / HDLC-Lite
- **Zigbee PRO (`05-3474`)** — NWK framing, source routing, MTORR, neighbor tables, 15 s Link Status, APS framing/dedup/tunneling, NWK/APS AES-128-CCM\* security, and ZDO discovery/commissioning
- **Base Device Behavior (`13-0402`)** — Trust Center Link Keys, BDB Install Codes, and **Inter-PAN / Touchlink** commissioning
- **Zigbee Green Power (`14-0563`)** — Stub NWK framing (`AppId::SrcId` & `AppId::Ieee`), AES-128-CCM\* `MIC-32` / `ENC-MIC-32` security, and bounded replay protection (`green_power`)
- **Zigbee Cluster Library (`ZCL r8`)** — attribute read/report codecs and core clusters (On/Off, Level Control, Color Control, Groups, Green Power, Touchlink)
- **TI Z-Stack 3.x.0 ZNP** — Monitor & Test (MT) wire protocol server (`zigbee-znp`) with `NvStore` persistence for stock Zigbee2MQTT and Home Assistant ZHA

1. **Modules mirror the specifications.** `zigbee-host` is structured directly along **Zigbee PRO (`05-3474`)**, **BDB (`13-0402`)**, **Green Power (`14-0563`)**, and **ZCL r8**:
   - `mac` — IEEE 802.15.4-2015 association, beacons, and indirect TX constants
   - `nwk_layer` — NWK framing, source routing, MTORR, neighbor tables, 15 s Link Status, and Inter-PAN FCF detection
   - `aps` — APS framing, duplicate filtering, tunneling, Inter-PAN / Touchlink, and ZCL r8 codecs
   - `green_power` — Zigbee Green Power (`14-0563`) Stub NWK, CCM\* security, and replay table
   - `security` — NWK/APS AES-128-CCM\*, Trust Center Link Keys, and BDB Install Codes
   - `zdo` — ZDO discovery, `Mgmt_Lqi`, `Mgmt_Rtg`, `Mgmt_Permit_Joining`, `Device_annce`
   - `persist` — `no_std` non-volatile storage traits
   - `storm_shaper` — onboard burst & airtime shaping

2. **Real-world quirks live behind `// EDGE-CASE:` markers.** Commercial devices regularly bend the spec. Instead of silently mutating spec logic, every real-world accommodation is isolated in an explicitly annotated `// EDGE-CASE:` block explaining *why* COTS hardware deviates — for example:
   - Accepting unsecured NWK Rejoin Requests during COTS Trust Center Rejoin
   - Fallback source-route seeding from `mac.src_short` on routed incoming frames
   - Filtering RFDs, evicting stale routers after 3 missed Link Status cycles, and capping Link Status payloads to Top-20 sorted by short address
   - Capping dead sleepy-child indirect TX queues at `MAX_INDIRECT_TX_PER_DEVICE` (16)

3. **Onboard `StormShaper` & MultiPAN airtime discipline.** Built directly into `zigbee-host` so both Z2M and ZHA benefit with zero host plugins:
   - **100 ms multi-bulb Groupcast coalescer** — collapses a 20-light Siri/scene stampede into a single APS Groupcast (with optional staggered unicast verification sweeps).
   - **2 s NWK broadcast token bucket** (burst capacity 2) — prevents broadcast storms from starving Thread or wedging routers.
   - **State-aware deduplication** (30 s TTL) — skips redundant `On`/`Off` commands for lights already known to be in the target state.
   - **Paced APS unicast queue** — 20 ms inter-frame spacing, APS ACK tracking, and bounded retries (max 3 retries, 1,500 ms timeout).
   - **MultiPAN-native defaults** — `MAX_END_DEVICE_CHILDREN = 0` (`end_device_capacity = false` in beacons) keeps sleepy end devices on mains-powered routers instead of the shared radio, and ZCL `disable_default_response = true` cuts routine Zigbee airtime by ~40%.

---

## Workspace Crates

| Crate | `no_std` | Unsafe Policy | Role |
| :--- | :---: | :---: | :--- |
| [`crates/ieee802154-core`](crates/ieee802154-core) | Yes | `#![forbid(unsafe_code)]` | IEEE 802.15.4-2015 MAC framing, AES-128-CCM\*, CRC-16, and OpenThread Multi-IID Spinel / HDLC-Lite codec |
| [`crates/zigbee-host`](crates/zigbee-host) | Yes (`+alloc`) | `#![forbid(unsafe_code)]` | Zigbee PRO (`05-3474`), BDB (`13-0402` + Inter-PAN/Touchlink), Green Power (`14-0563`), ZCL r8, NWK/APS security, ZDO, NV persistence, and `StormShaper` |
| [`crates/zigbee-znp`](crates/zigbee-znp) | Yes (`+alloc`) | `#![forbid(unsafe_code)]` | Zero-dependency Z-Stack 3.x.0 Monitor & Test (MT) / ZNP serial wire protocol server and `NvStore` trait |
| [`crates/zigbee-ncp`](crates/zigbee-ncp) | Yes (`+alloc`) | `#![forbid(unsafe_code)]` core (`unsafe` isolated to `ffi`) | Wires `ZnpServer` to `ZigbeeHost`, exports C FFI ([`zigbee_ncp_ffi.h`](crates/zigbee-ncp/include/zigbee_ncp_ffi.h)), and builds `zigbee-ncp-host` (`std` feature) |
| [`firmware/esp32s3-zigbee-ncp-shim`](firmware/esp32s3-zigbee-ncp-shim) | Yes (`staticlib`) | Allocator/panic shim only | Standalone ESP-IDF `libzigbee_ncp.a` shim forwarding Rust allocations to `malloc`/`free`/`realloc` and panics to `abort()` |

---

## Deployment Runbooks

Choose either **Runbook A (On-Host Daemon)** for any Linux/macOS/Windows host with a Spinel RCP, or **Runbook B (In-Firmware Onboard NCP)** to run the exact same Rust stack inside the ZBT-2's ESP32-S3 with zero host daemon.

### Ready-to-Paste Example Configs

- [`examples/z2m-on-host.yaml`](examples/z2m-on-host.yaml) — Zigbee2MQTT `configuration.yaml` snippet for `zigbee-ncp-host` over TCP (`:6638`)
- [`examples/z2m-in-firmware-zbt2.yaml`](examples/z2m-in-firmware-zbt2.yaml) — Zigbee2MQTT `configuration.yaml` snippet for direct ZBT-2 onboard NCP on `if02`
- [`examples/zigbee-ncp-host.service`](examples/zigbee-ncp-host.service) — Hardened `systemd` service unit (`Restart=always`, `UMask=0077`, filesystem confinement)
- [`examples/zha-setup.md`](examples/zha-setup.md) — Home Assistant ZHA (`zigpy-znp`) setup guide for both on-host TCP and in-firmware USB

---

### Runbook A: On-Host Daemon (`zigbee-ncp-host`)

#### 1. Build `zigbee-ncp-host`

Native release build (requires Rust `1.88+`):

```bash
cargo build --release -p zigbee-ncp --features std --bin zigbee-ncp-host
# Output: target/release/zigbee-ncp-host
```

Static Linux ARM64 cross-compile (e.g. Raspberry Pi 4/5 / Home Assistant OS):

```bash
rustup target add aarch64-unknown-linux-musl
cargo build --release --target aarch64-unknown-linux-musl -p zigbee-ncp --features std --bin zigbee-ncp-host
# Output: target/aarch64-unknown-linux-musl/release/zigbee-ncp-host
```

#### 2. Run Against an OpenThread / MultiPAN Spinel RCP

- **ZBT-2 Dual-CDC (`if02`)**: the ESP32-S3 bridge transparently stamps/strips Spinel `IID 1`, so pass `--spinel-wire-iid 0`:

```bash
./target/release/zigbee-ncp-host \
  --spinel /dev/serial/by-id/usb-Open-MultiPAN_ZBT-2_Open-MultiPAN_<SERIAL>-if02 \
  --baud 460800 \
  --spinel-wire-iid 0 \
  --listen 127.0.0.1:6638 \
  --nv-file /var/lib/zigbee-ncp/zigbee_ncp_nv.bin \
  --ieee 0x00124b0000000001
```

- **Raw MultiPAN Spinel RCP** (direct UART or `tcp://<host>:<port>` carrying multiplexed IIDs on the wire): keep the default `--spinel-wire-iid 1`:

```bash
./target/release/zigbee-ncp-host \
  --spinel /dev/ttyACM1 \
  --baud 460800 \
  --spinel-wire-iid 1 \
  --listen 127.0.0.1:6638 \
  --nv-file /var/lib/zigbee-ncp/zigbee_ncp_nv.bin \
  --ieee 0x00124b0000000001
```

All `zigbee-ncp-host` CLI flags and defaults (verified against [`zigbee_ncp_host.rs`](crates/zigbee-ncp/src/bin/zigbee_ncp_host.rs)):

| Flag | Default | Description |
| :--- | :--- | :--- |
| `--spinel <target>` | *(required)* | Spinel serial device path or `tcp://host:port` |
| `--baud <rate>` | `460800` | Serial baud rate |
| `--spinel-wire-iid <0\|1>` | `1` | Spinel wire IID on transport (`0..=3`; use `0` for ZBT-2 Dual-CDC `if02`, `1` for raw MultiPAN RCP) |
| `--listen <addr>` | `0.0.0.0:6638` | ZNP TCP listen address (use `127.0.0.1:6638` for local-only deployments) |
| `--ieee <hex>` | `0x00124b0000000001` | Coordinator 64-bit IEEE extended address in hex |
| `--nv-file <path>` | `/config/zigbee2mqtt/zigbee_ncp_nv.bin` | Atomic CRC32-verified NV persistence file (`0600` permissions) |
| `--init-nwk-fc <u32>` | `1` | Minimum initial outgoing NWK frame counter (raise when migrating an existing network) |
| `--init-aps-fc <u32>` | `1` | Minimum initial outgoing APS frame counter |
| `--verbose` | `false` | Log all ZNP TX/RX frames |

#### 3. Install as a Hardened `systemd` Service

Use the ready-to-paste unit in [`examples/zigbee-ncp-host.service`](examples/zigbee-ncp-host.service) (`Restart=always`, `UMask=0077`, `ProtectSystem=strict`, dedicated `zigbee-ncp` user in `dialout`):

```bash
sudo install -m 0755 target/release/zigbee-ncp-host /usr/local/bin/zigbee-ncp-host
sudo useradd --system --no-create-home --groups dialout --shell /usr/sbin/nologin zigbee-ncp
sudo install -d -m 0700 -o zigbee-ncp -g zigbee-ncp /var/lib/zigbee-ncp
sudo cp examples/zigbee-ncp-host.service /etc/systemd/system/zigbee-ncp-host.service
sudo systemctl daemon-reload
sudo systemctl enable --now zigbee-ncp-host.service
```

#### 4. Connect Stock Zigbee2MQTT or ZHA

- **Zigbee2MQTT** — copy [`examples/z2m-on-host.yaml`](examples/z2m-on-host.yaml) into your `configuration.yaml`:
  ```yaml
  serial:
    port: tcp://127.0.0.1:6638
    adapter: zstack
  ```
- **Home Assistant ZHA** — follow [`examples/zha-setup.md`](examples/zha-setup.md) (select **ZNP**, serial device `socket://127.0.0.1:6638`).

---

### Runbook B: In-Firmware Onboard NCP (ZBT-2 ESP32-S3)

Run `zigbee-host` directly inside the Nabu Casa ZBT-2's **ESP32-S3** so USB `if00` serves Thread (OTBR) and USB `if02` exposes **Z-Stack 3.x.0 ZNP** natively over USB — **zero host daemon required**.

#### 1. Cross-Compile `libzigbee_ncp.a` for Xtensa ESP32-S3

Requires the Espressif Rust toolchain (`espup install`, `+esp` toolchain):

```bash
cd firmware/esp32s3-zigbee-ncp-shim
cargo +esp build --release --target xtensa-esp32s3-none-elf -Z build-std=core,alloc
# Output: target/xtensa-esp32s3-none-elf/release/libzigbee_ncp.a
```

#### 2. Link Into ESP-IDF (`open-multipan`)

In the companion [`open-multipan`](https://github.com/gregoreesmaa/open-multipan) ESP32-S3 project (`firmware/zbt2-stock-multipan/esp32s3`, ESP-IDF >= 5.2), copy `libzigbee_ncp.a` into `prebuilt/libzigbee_ncp.a` (or pass `-DZIGBEE_NCP_LIB=/path/to/libzigbee_ncp.a`) and build with the onboard NCP overlay (`CONFIG_MULTIPAN_ONBOARD_ZIGBEE_NCP=y` + `partitions_ncp.csv`):

```bash
cp /path/to/zigbee-host/firmware/esp32s3-zigbee-ncp-shim/target/xtensa-esp32s3-none-elf/release/libzigbee_ncp.a \
   prebuilt/libzigbee_ncp.a

idf.py -B build-ncp \
  -DSDKCONFIG_DEFAULTS="sdkconfig.defaults;sdkconfig.ncp.defaults" \
  build
```

`partitions_ncp.csv` reserves a dedicated **128 KB `nvs` partition at `0x9000`** for Z-Stack NV items (network key, device table, frame counters, TCLK seed) and places the `factory` application at **`0x30000`**.

#### 3. Flash the ZBT-2 ESP32-S3 via `esptool`

Enter ESP32-S3 ROM USB Download Bootloader by opening ZBT-2 `if00` sequentially at `150` → `300` → `1200` baud (within 5 s) to reach the `cmd> ` prompt and sending `be`.

- **Fresh flash (merged image at `0x0` — first install or partition table change):**
  ```bash
  esptool --chip esp32s3 merge-bin -o zbt2-ncp-merged.bin \
    --flash-mode dio --flash-freq 80m --flash-size 2MB \
    0x0     build-ncp/bootloader/bootloader.bin \
    0x8000  build-ncp/partition_table/partition-table.bin \
    0x30000 build-ncp/zbt2_multipan_bridge.bin

  esptool --chip esp32s3 --port <BOOTLOADER_PORT> write-flash \
    --flash-mode dio --flash-freq 80m --flash-size 2MB \
    0x0 zbt2-ncp-merged.bin
  ```
- **NVS-preserving firmware upgrade (app-only at `0x30000` — keeps paired Zigbee network & keys intact):**
  ```bash
  esptool --chip esp32s3 --port <BOOTLOADER_PORT> write-flash \
    --flash-mode dio --flash-freq 80m --flash-size 2MB \
    0x30000 build-ncp/zbt2_multipan_bridge.bin
  ```

#### 4. Connect Stock Zigbee2MQTT or ZHA Directly Over USB

- **Zigbee2MQTT** — copy [`examples/z2m-in-firmware-zbt2.yaml`](examples/z2m-in-firmware-zbt2.yaml) into your `configuration.yaml`:
  ```yaml
  serial:
    port: /dev/serial/by-id/usb-Open-MultiPAN_ZBT-2_Open-MultiPAN_<SERIAL>-if02
    adapter: zstack
    baudrate: 460800
    rtscts: false
  ```
- **Home Assistant ZHA** — follow [`examples/zha-setup.md`](examples/zha-setup.md) (select **ZNP**, `-if02` device, `460800` baud, flow control `None`).

---

### Embedded C FFI (`libzigbee_ncp.a`)

For custom embedded targets, include [`crates/zigbee-ncp/include/zigbee_ncp_ffi.h`](crates/zigbee-ncp/include/zigbee_ncp_ffi.h) and drive the NCP from your serial/Spinel event loop:

```c
#include "zigbee_ncp_ffi.h"

zigbee_ncp_nv_vtable_t nv = {
    .ctx = my_nvs_ctx,
    .get = my_nv_get,
    .set = my_nv_set,
    .del = my_nv_del,
    .len = my_nv_len,
};

ZigbeeNcpHandle *ncp = zigbee_ncp_create(
    coordinator_ieee,
    tclk_seed_32,          /* 32-byte CSPRNG seed, or NULL */
    nv,                    /* zero-init for in-memory fallback */
    on_znp_tx, znp_ctx,
    on_spinel_tx, rcp_ctx
);

/* Feed incoming bytes/frames and advance periodic timers (microseconds): */
zigbee_ncp_feed_znp_bytes(ncp, rx_buf, rx_len, now_us);
zigbee_ncp_feed_spinel_frame(ncp, spinel_frame, frame_len, now_us);
zigbee_ncp_tick(ncp, now_us);

/* On USB/serial host disconnect (keeps network & radio state intact): */
zigbee_ncp_on_host_disconnect(ncp);

/* Shutdown: */
zigbee_ncp_destroy(ncp);
```

---

## Testing & Verification

The workspace ships with **340 unit and integration tests** covering IEEE 802.15.4 framing/AES-CCM\*, Zigbee PRO NWK routing & APS/ZDO security, Z-Stack 3.x.0 ZNP wire compliance, storm shaping at scale, and end-to-end ZNP ↔ Spinel flows:

```bash
# Run all 340 workspace tests (including std host binary support)
cargo test --workspace --all-features

# Verify pure no_std compilation of core crates
cargo check --workspace --no-default-features

# Lint with clippy
cargo clippy --workspace --all-targets --all-features -- -D warnings
```

| Crate | Verified Tests | Focus |
| :--- | :---: | :--- |
| `ieee802154-core` | 74 | 802.15.4 MAC, AES-128-CCM\*, CRC-16, Spinel/HDLC-Lite clean-room spec vectors |
| `zigbee-host` | 160 | NWK routing/MTORR/Link Status, APS/ZCL, CCM\* security, ZDO, NV persistence, `StormShaper` |
| `zigbee-znp` | 44 | MT framing/FCS, Z-Stack 3.x.0 startup & AF/ZDO/NV/BDB wire compliance |
| `zigbee-ncp` | 62 | ZNP ↔ Spinel E2E, border/edge cases, storm & scale, release regression suite |

---

## Documentation & Related Projects

- [Architecture Guide](ARCHITECTURE.md) — deep dive into layering, MultiPAN Spinel `IID 1`, security, and persistence
- [Contributing Guide](CONTRIBUTING.md) — development workflow, spec-first conventions, and `// EDGE-CASE:` policy
- [Security Policy](SECURITY.md) — vulnerability reporting and cryptographic design notes
- [`open-multipan`](https://github.com/gregoreesmaa/open-multipan) — companion MultiPAN firmware for the Nabu Casa ZBT-2 (EFR32MG24 + ESP32-S3)

## License

Dual-licensed under either of:

- Apache License, Version 2.0 ([LICENSE-APACHE](LICENSE-APACHE))
- MIT License ([LICENSE-MIT](LICENSE-MIT))

at your option.
