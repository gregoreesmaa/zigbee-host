# Architecture

`zigbee-host` is a clean-room, `#![no_std]` + `alloc` Zigbee 3.0 coordinator and Network Co-Processor (NCP) stack written in Rust. It bridges standard **Z-Stack 3.x.0 ZNP (Monitor & Test)** serial hosts (such as Zigbee2MQTT and ZHA / `zigpy-znp`) to an **OpenThread Multi-IID Spinel (`IID 1`)** 802.15.4 radio co-processor (RCP), enabling concurrent Thread (`IID 0`) and Zigbee (`IID 1`) operation on a single radio. The exact same `zigbee-ncp` crate builds both deployment targets: a Linux/host daemon (`zigbee-ncp-host`) and an onboard ESP32-S3 static library (`libzigbee_ncp.a`) linked into `open-multipan`.

All protocol crates enforce `#![forbid(unsafe_code)]`; `unsafe` is strictly isolated to the optional C ABI boundary (`zigbee-ncp::ffi`) and the ESP32-S3 ESP-IDF allocator shim (`firmware/esp32s3-zigbee-ncp-shim`).

---

## System Topology

```mermaid
flowchart TD
    Host["ZNP Host (Zigbee2MQTT / ZHA)"]
    ZnpServer["zigbee-znp::ZnpServer (MT Serial Codec & NV Store)"]
    Ncp["zigbee-ncp::ZigbeeNcp (Glue, State Sync & FFI)"]
    ZbHost["zigbee-host::ZigbeeHost (NWK / APS / ZDO / Trust Center)"]
    Shaper["zigbee-host::StormShaper (Two-Gear 9s BTT Governor & Coalescer)"]
    Core["ieee802154-core (MAC, AES-128-CCM*, Spinel IID 1)"]
    Radio["MultiPAN 802.15.4 RCP (Spinel IID 1 / MG24)"]
    Thread["OpenThread Border Router (Spinel IID 0)"]

    Host <-->|"ZNP MT Frames (UART / USB-CDC)"| ZnpServer
    ZnpServer <-->|"ZnpAction / MT Indications"| Ncp
    Ncp <-->|"AF / ZDO / Commissioning API"| ZbHost
    ZbHost <-->|"Paced Unicast / Groupcast / Broadcast"| Shaper
    Shaper <-->|"PSDU & CCM* Frames"| Core
    Core <-->|"Spinel IID 1 (StreamRaw)"| Radio
    Thread <-.->|"Spinel IID 0 (Concurrent Thread)"| Radio
```

---

## Command & Radio Dataflow

The sequence below traces a typical host-initiated ZCL command (e.g., turning off a group of lights from Zigbee2MQTT or ZHA) down to the 802.15.4 radio and back through APS acknowledgement:

```mermaid
sequenceDiagram
    participant App as Z2M / ZHA
    participant ZNP as ZnpServer
    participant NCP as ZigbeeNcp
    participant Host as ZigbeeHost
    participant Shaper as StormShaper
    participant RCP as Spinel IID 1 Radio

    App->>ZNP: AF_DATA_REQUEST (SREQ)
    ZNP-->>App: AF_DATA_REQUEST (SRSP: Success)
    ZNP->>NCP: ZnpAction::SendAfData
    NCP->>Host: Queue AF / ZCL payload
    Host->>Shaper: Enqueue (Two-Gear 9s BTT governor / semantic coalescing / dedup)
    Note over Shaper: Coalesces absolute On/Off/Level/Color bursts<br/>into APS Groupcast or paces unicasts
    Shaper->>Host: ScheduledTx (tick)
    Host->>RCP: Spinel IID 1 PropValueSet(StreamRaw) [MAC + NWK CCM* + APS + ZCL]
    RCP-->>Host: Spinel IID 1 PropValueIs(StreamRaw) [APS ACK]
    Host->>NCP: HostEvent::ApsAck
    NCP->>ZNP: build_af_data_confirm(Success)
    ZNP-->>App: AF_DATA_CONFIRM (AREQ)
```

---

## Workspace Crate Layout

| Crate / Package | `#![no_std]` | `unsafe` Policy | Responsibility |
| :--- | :---: | :---: | :--- |
| `crates/ieee802154-core` | Yes (no `alloc`) | `#![forbid(unsafe_code)]` | IEEE 802.15.4-2015 MAC framing, AES-128-CCM\*, CRC-16/CCITT, Spinel & HDLC-Lite codec |
| `crates/zigbee-host` | Yes (`+ alloc`) | `#![forbid(unsafe_code)]` | Zigbee PRO NWK/APS/ZCL/ZDO stack, Trust Center security, persistence snapshots, MultiPAN `StormShaper` |
| `crates/zigbee-znp` | Yes (`+ alloc`) | `#![forbid(unsafe_code)]` | Z-Stack 3.x.0 Monitor & Test (MT) framing, SREQ/SRSP/AREQ state machine, OSAL & extended NV store |
| `crates/zigbee-ncp` | Yes (`+ alloc`) | `ffi` module only | Wires `ZnpServer` to `ZigbeeHost`, exposes C ABI (`zigbee_ncp_ffi.h`) and optional `zigbee-ncp-host` `std` binary |
| `firmware/esp32s3-zigbee-ncp-shim` | Yes (`+ alloc`) | Allocator & panic glue | Produces `libzigbee_ncp.a` staticlib for ESP-IDF on ESP32-S3 (`CONFIG_MULTIPAN_ONBOARD_ZIGBEE_NCP`) |

---

## Specification-to-Module Mapping

All protocol behavior is implemented directly from public specifications: **IEEE 802.15.4-2015**, **Zigbee PRO (`05-3474-23`, r22/r23)**, **Zigbee Base Device Behavior (`13-0402`, BDB)**, and **Zigbee Green Power (`14-0563`)**.

| Specification Section | Protocol Feature | Module & Key Types |
| :--- | :--- | :--- |
| **IEEE 802.15.4-2015 §7.2–7.5** | MAC Data, Beacon, Association Req/Rsp, Data Request, FCF & addressing | `ieee802154_core::frame`, `zigbee_host::mac` |
| **IEEE 802.15.4-2015 Annex B** | AES-128-CCM\* authenticated encryption (`EncMic32` / `Mic32`) | `ieee802154_core::aes_ccm` |
| **OpenThread Spinel Draft** | Multi-IID framing (`IID 0` Thread, `IID 1` Zigbee), `StreamRaw`, HDLC-Lite | `ieee802154_core::spinel` |
| **Zigbee PRO `05-3474-23` §2.2** | APS Data/Command/ACK headers, duplicate table (`ApsDupTable`), Tunnel Data | `zigbee_host::aps_zcl` (`zigbee_host::aps`) |
| **Zigbee PRO `05-3474-23` §2.4** | ZDO discovery & management (`DeviceAnnce`, `NodeDesc`, `PowerDesc`, `ActiveEp`, `SimpleDesc`, `MatchDesc`, `MgmtLqi`, `MgmtRtg`, `MgmtPermitJoining`, `NwkAddr`/`IeeeAddr`) | `zigbee_host::aps_zcl` (`zigbee_host::zdo`) |
| **Zigbee PRO `05-3474-23` §3.3–3.6** | NWK framing, beacons (`end_device_capacity = false` for MultiPAN), Link Status (15 s), cold-boot (`+2 s`) & rate-limited failover MTORR, Route Record & Source Routing (`SourceRouteCache`), Route Req/Rep, Leave, Rejoin, End Device Timeout, direct SED indirect TX & child-table hardening (`EndDeviceTimeoutReq` / `Rejoin` / `Device_annce` router & non-sleepy protection) | `zigbee_host::nwk` (`zigbee_host::nwk_layer`), `zigbee_host::host` |
| **Zigbee PRO `05-3474-23` §4.3–4.6** | NWK & APS CCM\* security, Auxiliary Security Header, 13-byte nonce, monotonic frame counters, `Transport-Key`, `Update-Device`, `Request-Key`, `Verify-Key`, `Confirm-Key` | `zigbee_host::nwk`, `zigbee_host::aps_zcl` (`zigbee_host::security`), `zigbee_host::host` |
| **Zigbee BDB `13-0402` §10** | Global Trust Center Link Key (`ZigBeeAlliance09`), Install Code CRC-16 + MMO-128 key derivation, Key-Transport / Key-Load / Key-Verify HMAC-MMO hashes, per-device TCLK exchange, Inter-PAN / Touchlink commissioning with per-frame `PROP_STREAM_RAW` channel metadata (`[channel, 4, 0]` / `[channel]`) for opportunistic off-channel scans | `zigbee_host::aps_zcl` (`zigbee_host::security`, `zigbee_host::aps`), `zigbee_host::nwk_layer`, `zigbee_host::host`, `zigbee_ncp::ncp` |
| **Zigbee Green Power `14-0563`** | Stub NWK framing (`AppId::SrcId` & `AppId::Ieee`), AES-128-CCM\* `MIC-32` / `ENC-MIC-32` security, persisted `GpReplayTable` + `gp_keys`, EP 242 GP Proxy Basic (`0x0021`) | `zigbee_host::green_power`, `zigbee_ncp::ncp` |
| **Zigbee Cluster Library (ZCL)** | General & HA clusters (`OnOff`, `LevelControl`, `Groups`, `ReadAttributes`, `ReportAttributes`, `ConfigureReporting`) with `disable_default_response = true` | `zigbee_host::aps_zcl` |
| **MultiPAN Coexistence** | `MAX_END_DEVICE_CHILDREN = 0` (with direct SED indirect TX for backup-restored children), Two-Gear 9 s BTT sliding-window broadcast governor (`<= 7` multi-hop / 9 s), absolute-only semantic Groupcast coalescing (`On`/`Off`/`Level`/`Color`), state-aware dedup, paced APS unicast retries | `zigbee_host::storm_shaper`, `zigbee_host::host` |
| **Z-Stack 3.x.0 MT / ZNP Wire** | `SYS` (`SYS_PING` `MT_CAP_APP_CNF = 0x0400`), `AF`, `ZDO`, `SAPI`, `UTIL`, `APP_CNF`, `GP`, `AF_INTER_PAN_CTL`; full `coordinator_backup.json` restore & symmetric export (`NV_NIB`, `EX_ADDRMGR`, `EX_DEVICE_LIST`, `EX_TCLK_TABLE`, `NV_APS_LINK_KEY_TABLE`, `EX_APS_KEY_DATA_TABLE`) | `zigbee_znp::{frame, commands, nv, server}`, `zigbee_ncp::ncp` |

---

## Clean-Room C FFI Contract (`zigbee_ncp_ffi.h`)

The C ABI in [`crates/zigbee-ncp/include/zigbee_ncp_ffi.h`](crates/zigbee-ncp/include/zigbee_ncp_ffi.h) is intentionally minimal, callback-driven, and single-threaded (no background threads or OS primitives required). The host firmware drives the NCP via 6 core lifecycle/IO functions (plus 1 framing toggle):

| Function | Role |
| :--- | :--- |
| `zigbee_ncp_create(ieee, tclk_seed_32, nv, znp_tx_cb, znp_tx_ctx, spinel_tx_cb, spinel_tx_ctx)` | Allocates an opaque `ZigbeeNcpHandle` with coordinator IEEE address, optional 32-byte CSPRNG seed, NV storage vtable (`get`/`set`/`del`/`len`), and outbound ZNP / Spinel TX callbacks. |
| `zigbee_ncp_destroy(handle)` | Zeroizes key material on drop and frees the `ZigbeeNcpHandle` (NULL-safe). |
| `zigbee_ncp_feed_znp_bytes(handle, data, len, now_us)` | Feeds raw UART/USB-CDC bytes from Z2M/ZHA into the MT decoder and dispatches resulting ZNP responses and Spinel `IID 1` frames via callbacks. |
| `zigbee_ncp_feed_spinel_frame(handle, frame, len, now_us)` | Feeds one decoded Spinel `IID 1` frame from the MultiPAN RCP and emits ZNP indications / radio replies. |
| `zigbee_ncp_tick(handle, now_us)` | Advances periodic timers (permit-join expiry, 15 s Link Status, `StormShaper` pacing/retries, indirect TX persistence). |
| `zigbee_ncp_on_host_disconnect(handle)` | Resets the ZNP MT decoder and drops unsent ZNP TX frames on USB/serial disconnect **without** tearing down the formed Zigbee network or Spinel radio state. |
| `zigbee_ncp_set_ot_stream_raw_meta(handle, enabled)` | Optional toggle for OpenThread `StreamRaw` TX metadata framing (`u16 LE psdu_len \|\| psdu \|\| StreamRawTxMeta`) on outbound Spinel `IID 1` frames. |

---

## ESP32-S3 Memory & Flash Footprint

When compiled for embedded targets via `firmware/esp32s3-zigbee-ncp-shim` (`libzigbee_ncp.a`) with the workspace release profile (`opt-level = "s"`, `lto = true`, `codegen-units = 1`):

- **Allocator & Runtime:** Zero Rust `std` dependency; `EspIdfAllocator` forwards `alloc`/`dealloc`/`realloc` directly to ESP-IDF's thread-safe FreeRTOS `malloc`/`free`/`realloc`, and panics map directly to ESP-IDF `abort()`.
- **Flash Footprint:** ~150–220 KB `.text`/`.rodata` in `libzigbee_ncp.a` (size-optimized with LTO, single-table AES, optional `small-crc` feature on `ieee802154-core`).
- **RAM Footprint:** ~24–48 KB steady-state heap for a typical 30–60 device Zigbee 3.0 network (neighbor table, source-route cache, APS duplicate table, `StormShaper` queues, and NV cache), leaving ample headroom on ESP32-S3 SRAM alongside the USB/UART bridge and Spinel muxer.
- **NOR Flash Wear Reduction:** Inbound-only RX frame counter updates (`rx_fc_dirty`) flush on a 30-minute cadence (`RX_FC_SNAPSHOT_FLUSH_INTERVAL_US = 1_800_000_000` µs, ~30× NOR flash wear reduction vs. 1-minute writes), and `addr_table_dirty` triggers persistence only on actual table transitions; outbound frame-counter jumps, key mutations, and GP key updates still persist immediately.
- **No Interrupt-Context Allocation:** All FFI calls run from the host bridge task loop; callbacks receive borrowed slices valid for the duration of the call, avoiding extra copies.
