# Home Assistant ZHA (`zigpy-znp`) Setup Guide

`zigbee-host` implements the standard **TI Z-Stack 3.x.0 ZNP** wire protocol, so Home Assistant's built-in **Zigbee Home Automation (ZHA)** integration (`zigpy-znp`) works out of the box in both deployment modes — no custom integration or patches required.

---

## Mode A: On-Host Daemon (`zigbee-ncp-host` over TCP)

Use this when `zigbee-ncp-host` is running as a host daemon (see [`zigbee-ncp-host.service`](zigbee-ncp-host.service)) and listening on TCP port `6638`.

1. In Home Assistant, go to **Settings → Devices & services → + Add Integration → Zigbee Home Automation**.
2. On the **Select serial port** screen, choose **Enter Manually**.
3. On **Radio Type**, select **ZNP = Texas Instruments Z-Stack ZNP protocol: CC253x, CC26x2, CC13x2**.
4. On **Serial Port Settings**:
   - **Serial device path:** `socket://127.0.0.1:6638` *(or `socket://<host-ip>:6638` if Home Assistant runs in a separate container/VM)*
   - **Port speed:** `460800` *(ignored by TCP sockets, any value works)*
   - **Data flow control:** *(leave empty / None)*
5. On **Network Formation**, choose **Keep radio network settings** (if restoring/migrating) or **Erase network settings and create a new network**.

---

## Mode B: In-Firmware Onboard NCP (ZBT-2 ESP32-S3 Direct USB)

Use this when the Nabu Casa ZBT-2 ESP32-S3 is flashed with `open-multipan` (`CONFIG_MULTIPAN_ONBOARD_ZIGBEE_NCP=y`, linking `libzigbee_ncp.a`). No host daemon is needed — `if00` serves Thread/OTBR and `if02` exposes Z-Stack 3.x.0 ZNP directly over USB CDC-ACM.

1. Confirm the ZBT-2 Zigbee CDC port on your Home Assistant host:
   ```bash
   ls -l /dev/serial/by-id/*ZBT-2*
   ```
   - `...-if00` → Thread / OpenThread Border Router (Spinel `IID 0`)
   - `...-if02` → Zigbee ZNP NCP (**select this one for ZHA**)
2. In Home Assistant, go to **Settings → Devices & services → + Add Integration → Zigbee Home Automation**.
3. On **Select serial port**, select the `-if02` device (or choose **Enter Manually** and enter `/dev/serial/by-id/usb-Open-MultiPAN_ZBT-2_Open-MultiPAN_<SERIAL>-if02`).
4. On **Radio Type**, select **ZNP = Texas Instruments Z-Stack ZNP protocol: CC253x, CC26x2, CC13x2**.
5. On **Serial Port Settings**:
   - **Serial device path:** `/dev/serial/by-id/usb-Open-MultiPAN_ZBT-2_Open-MultiPAN_<SERIAL>-if02`
   - **Port speed:** `460800`
   - **Data flow control:** `None` (no `rtscts`, no `xonxoff`)
6. Complete **Network Formation** (or restore from a ZHA/Open Coordinator Backup JSON).

---

## MultiPAN Channel Alignment

When sharing a single 802.15.4 radio with **OpenThread Border Router (OTBR)**, Zigbee **must** run on the same 802.15.4 channel as your Thread network (for example, channel `15`).

To pin ZHA's channel before forming a new network (or verify it), add the following to Home Assistant's `configuration.yaml` and restart HA before running ZHA setup:

```yaml
zha:
  zigpy_config:
    network:
      channel: 15
      channels: [15]
```

## Notes & Troubleshooting

- **Do not run ZHA and Zigbee2MQTT simultaneously** against the same ZNP endpoint (`:6638` or `-if02`).
- **Coordinator backup & migration:** Full Z-Stack 3.x.0 `coordinator_backup.json` restore and symmetric export (`NV_NIB`, `EX_ADDRMGR`, `EX_DEVICE_LIST` direct SED restore, `EX_TCLK_TABLE`, `NV_APS_LINK_KEY_TABLE`, `EX_APS_KEY_DATA_TABLE`) is supported in both modes. ZHA automatically restores network keys and bumps NWK/APS frame counters when restoring from a coordinator backup. If you are running `zigbee-ncp-host` and migrating manually without a backup restore, pass `--init-nwk-fc` and `--init-aps-fc` above your previous coordinator's counters.
- **On-host NV persistence:** `zigbee-ncp-host` atomically persists Z-Stack NV items (network key, TCLK seed, device table, frame counters, GP keys/replay state) to `--nv-file` with `0600` permissions and CRC32 verification.
- **In-firmware NV persistence:** On ZBT-2 ESP32-S3, Z-Stack NV items live in the dedicated 128 KB ESP-IDF `nvs` partition (`0x9000` in `partitions_ncp.csv`), with a 30-minute `rx_fc_dirty` flush cadence (~30× NOR flash wear reduction). Use app-only flashing (`0x30000`) when upgrading firmware so your paired network survives intact.
