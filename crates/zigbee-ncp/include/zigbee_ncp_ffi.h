#ifndef ZIGBEE_NCP_FFI_H
#define ZIGBEE_NCP_FFI_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/** Opaque handle to a heap-allocated Zigbee 3.0 NCP instance. */
typedef struct ZigbeeNcpHandle ZigbeeNcpHandle;

/**
 * Callback invoked by the NCP when an outbound ZNP MT frame or Spinel IID 1
 * frame is ready for transmission.
 *
 * @param data  Pointer to encoded frame bytes (valid only for duration of callback).
 * @param len   Byte length of `data`.
 * @param ctx   Opaque user context pointer passed to `zigbee_ncp_create`.
 */
typedef void (*zigbee_ncp_tx_fn)(const uint8_t *data, size_t len, void *ctx);

/**
 * Non-volatile storage vtable backing ZNP OSAL and Z-Stack 3.x extended NV items.
 *
 * If both `get` and `set` are NULL, the NCP falls back to an internal in-memory
 * NV store (useful for bring-up and unit tests).
 */
typedef struct zigbee_ncp_nv_vtable {
    /** Opaque user context pointer passed as the first argument to every callback. */
    void *ctx;

    /**
     * Read NV item `(sys_id, item_id, sub_id)` into `out_buf` (capacity `buf_cap`).
     *
     * @return Number of bytes written (>= 0) on success, -1 if not found (eligible
     *         for negative caching), or <= -2 on buffer-too-small / transient I/O
     *         error (never negative-cached).
     */
    int32_t (*get)(
        void *ctx,
        uint8_t sys_id,
        uint16_t item_id,
        uint16_t sub_id,
        uint8_t *out_buf,
        size_t buf_cap);

    /**
     * Write NV item `(sys_id, item_id, sub_id)` with `len` bytes from `data`.
     *
     * @return 0 on success, non-zero on error.
     */
    int32_t (*set)(
        void *ctx,
        uint8_t sys_id,
        uint16_t item_id,
        uint16_t sub_id,
        const uint8_t *data,
        size_t len);

    /**
     * Delete NV item `(sys_id, item_id, sub_id)`.
     *
     * @return 1 if the item existed and was deleted, 0 otherwise.
     */
    int32_t (*del)(
        void *ctx,
        uint8_t sys_id,
        uint16_t item_id,
        uint16_t sub_id);

    /**
     * Query byte length of NV item `(sys_id, item_id, sub_id)`.
     *
     * @return Byte length (>= 0) if present, -1 if not found (eligible for negative
     *         caching), or <= -2 on transient I/O error (never negative-cached).
     */
    int32_t (*len)(
        void *ctx,
        uint8_t sys_id,
        uint16_t item_id,
        uint16_t sub_id);
} zigbee_ncp_nv_vtable_t;

/**
 * Create a new Zigbee 3.0 NCP instance.
 *
 * @param coordinator_ieee  64-bit IEEE extended address of the coordinator.
 * @param tclk_seed_32      Optional pointer to 32-byte CSPRNG seed for per-device
 *                          Trust Center Link Key generation (may be NULL).
 * @param nv                NV storage vtable (pass zero-initialized struct for
 *                          in-memory fallback).
 * @param znp_tx_cb         Callback for outbound ZNP MT serial frames (may be NULL).
 * @param znp_tx_ctx        Context pointer for `znp_tx_cb`.
 * @param spinel_tx_cb      Callback for outbound Spinel IID 1 frames to RCP (may be NULL).
 * @param spinel_tx_ctx     Context pointer for `spinel_tx_cb`.
 *
 * @return Newly allocated handle, or NULL on allocation failure.
 */
ZigbeeNcpHandle *zigbee_ncp_create(
    uint64_t coordinator_ieee,
    const uint8_t tclk_seed_32[32],
    zigbee_ncp_nv_vtable_t nv,
    zigbee_ncp_tx_fn znp_tx_cb,
    void *znp_tx_ctx,
    zigbee_ncp_tx_fn spinel_tx_cb,
    void *spinel_tx_ctx);

/**
 * Destroy a Zigbee 3.0 NCP instance and free all associated memory.
 * Safe to call with NULL.
 */
void zigbee_ncp_destroy(ZigbeeNcpHandle *handle);

/**
 * Feed raw serial bytes received from the ZNP host (e.g. Zigbee2MQTT / ZHA).
 * Emits any resulting ZNP responses/indications via `znp_tx_cb` and Spinel IID 1
 * frames via `spinel_tx_cb`.
 */
void zigbee_ncp_feed_znp_bytes(
    ZigbeeNcpHandle *handle,
    const uint8_t *data,
    size_t len,
    uint64_t now_us);

/**
 * Feed one decoded Spinel IID 1 frame received from the MultiPAN RCP (MG24).
 * Emits any resulting ZNP indications via `znp_tx_cb` and Spinel replies via
 * `spinel_tx_cb`.
 */
void zigbee_ncp_feed_spinel_frame(
    ZigbeeNcpHandle *handle,
    const uint8_t *frame,
    size_t len,
    uint64_t now_us);

/**
 * Advance periodic NCP timers (permit-join expiry, 15s Link Status, StormShaper
 * pacing/retries, indirect TX persistence) to `now_us`.
 */
void zigbee_ncp_tick(ZigbeeNcpHandle *handle, uint64_t now_us);

/**
 * Notify the NCP that the USB/serial host disconnected.
 * Resets the ZNP MT frame decoder and drops unsent ZNP TX frames without
 * tearing down the formed Zigbee network or Spinel IID 1 radio state.
 */
void zigbee_ncp_on_host_disconnect(ZigbeeNcpHandle *handle);

/**
 * Enable or disable OpenThread `StreamRaw` TX metadata framing
 * (`u16 LE psdu_len || psdu || StreamRawTxMeta`) on outbound Spinel IID 1 frames.
 */
void zigbee_ncp_set_ot_stream_raw_meta(ZigbeeNcpHandle *handle, bool enabled);

#ifdef __cplusplus
}
#endif

#endif /* ZIGBEE_NCP_FFI_H */
