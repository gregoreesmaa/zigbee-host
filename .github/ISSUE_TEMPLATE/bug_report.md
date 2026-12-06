---
name: Bug Report (Spec Compliance / COTS Interop)
about: Report a protocol bug, spec deviation, or COTS device interoperability issue
title: "[bug] "
labels: bug
---

## Summary
A concise description of the bug or interoperability failure.

## Environment
- **`zigbee-host` commit / version:**
- **Host software:** (e.g., Zigbee2MQTT `2.x`, ZHA / `zigpy-znp`, custom FFI host)
- **Target / Hardware:** (e.g., ESP32-S3 + MG24 MultiPAN RCP, Linux `zigbee-ncp-host`)
- **Affected Zigbee device(s):** (Manufacturer, model ID, firmware version, Router vs. Sleepy End Device)

## Specification Reference (if applicable)
- Spec & section (e.g., `Zigbee PRO 05-3474-23 §4.6.3`, `BDB 13-0402 §10.2`, `IEEE 802.15.4-2015 §7.5`):

## Expected Behavior
What should happen per the Zigbee specification or ZNP MT protocol.

## Actual Behavior
What happened instead.

## Reproduction & Logs
Please attach relevant logs, ZNP MT hex frames, Spinel `IID 1` frames, or a Wireshark `.pcapng` (redact your network key if sharing live captures).

```text
Paste logs or hex frames here
```
