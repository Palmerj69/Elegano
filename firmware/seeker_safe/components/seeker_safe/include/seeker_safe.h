/*
 * seeker_safe.h — Seeker Safe enforcement on a Seed Node (ESP32-S3 first).
 *
 * Mirrors the Python prototype's node rules (Elegana Book Two v3.1):
 *   - Stops are always allowed, matched on structured fields, never on split strings.
 *   - A stop that matches nothing is refused loudly (SEEKER_ERR_UNKNOWN_SCOPE).
 *   - Outputs are cut first, then the stop is persisted and read back.
 *   - Stops survive power loss. Unreadable or corrupt stop storage fails closed
 *     (everything stopped) until an owner-approved clear.
 *   - Until wall-clock time is known (SNTP or Core's hello), every grant is treated
 *     as expired, so the node stays in safe mode after a reboot.
 *   - The revocation-list sequence number never goes backwards.
 *   - Command IDs are checked against a persisted ring: duplicates return their stored
 *     status, reuse with different contents is refused.
 *
 * Platform-independent: storage and clock are injected, so the same code runs in
 * host unit tests and on ESP-IDF (see seeker_store_nvs.c).
 */
#pragma once

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#define SEEKER_NAME_MAX 32      /* 31 characters + NUL; same limit as the Python prototype */
#define SEEKER_MAX_STOPS 16     /* a full table converts to a node-wide stop (fail closed) */
#define SEEKER_CMD_RING 64      /* remembered command IDs */
#define SEEKER_CMD_ID_MAX 48
#define SEEKER_PHASH_LEN 32     /* SHA-256 of {node_id, module, capability, params} */

typedef enum {
    SEEKER_OK = 0,
    SEEKER_DUPLICATE,             /* command ID seen before with the same contents */
    SEEKER_ERR_MALFORMED,         /* name breaks the naming rules */
    SEEKER_ERR_UNKNOWN_SCOPE,     /* stop target matches nothing on this node */
    SEEKER_ERR_STORAGE,           /* persist or read-back failed; outputs were still cut */
    SEEKER_ERR_CORRUPT,           /* stored state unreadable; node failed closed */
    SEEKER_ERR_ROLLBACK,          /* older revocation list refused */
    SEEKER_ERR_REUSED,            /* command ID reused with different contents */
    SEEKER_ERR_STOPPED,
    SEEKER_ERR_TIME_UNKNOWN,
    SEEKER_ERR_EXPIRED,
    SEEKER_ERR_APPROVAL,          /* clearing a stop without a valid owner approval */
    SEEKER_ERR_NOT_INIT,
} seeker_err_t;

/* Must cut the capability's output (motor off, valve closed). Must not fail or block long. */
typedef void (*seeker_safe_fn)(void *ctx);

typedef struct {
    const char *module;           /* e.g. "sim.actuator" — dots allowed */
    const char *capability;       /* e.g. "pulse" — no dots */
    seeker_safe_fn safe_response;
    void *ctx;
} seeker_cap_t;

/* Storage backend. load: 0 = ok, 1 = not found, <0 = error. save: 0 = ok, <0 = error. */
typedef struct {
    int (*load)(void *ctx, const char *key, void *buf, size_t len);
    int (*save)(void *ctx, const char *key, const void *buf, size_t len);
    void *ctx;
} seeker_store_t;

/* Owner-approval verifier for clearing stops (ECDSA P-256 via mbedTLS, against the pinned
 * root). Returns true only if the approval is root-issued, owner-role, unexpired and bound to
 * exactly this node, module, capability and request ID. NULL means stops can never be cleared. */
typedef bool (*seeker_verify_clear_fn)(const uint8_t *approval, size_t len, const char *module,
                                       const char *capability, const char *request_id);

typedef struct {
    const seeker_cap_t *caps;
    size_t n_caps;
    seeker_store_t store;
    uint64_t (*mono_ms)(void);            /* monotonic milliseconds since boot */
    seeker_verify_clear_fn verify_clear;
} seeker_config_t;

/* Loads persisted state and applies safe responses for anything stopped.
 * Returns SEEKER_ERR_CORRUPT if stop storage was unreadable (node is now fully stopped). */
seeker_err_t seeker_safe_init(const seeker_config_t *cfg);

/* ---- names and scopes ---- */
bool seeker_valid_module(const char *s);
bool seeker_valid_capability(const char *s);
/* module "*" requires capability "*". Otherwise both must exist on this node. */
seeker_err_t seeker_scope_resolve(const char *module, const char *capability);

/* ---- stops ---- */
seeker_err_t seeker_stop_set(const char *module, const char *capability);
bool seeker_is_stopped(const char *module, const char *capability);
seeker_err_t seeker_stop_clear(const char *module, const char *capability, const char *request_id,
                               const uint8_t *approval, size_t approval_len);
size_t seeker_stop_count(void);

/* ---- time ---- */
void seeker_time_set(uint64_t unix_seconds);   /* from SNTP or Core's hello reply */
bool seeker_time_known(void);
uint64_t seeker_time_now(void);                /* 0 if unknown */

/* Final local gate before an effect (after the grant's signature, scope and tier checks). */
seeker_err_t seeker_cap_permitted(const char *module, const char *capability, uint64_t grant_expires_unix);

/* ---- revocations ---- */
seeker_err_t seeker_revseq_accept(uint32_t seq);
uint32_t seeker_revseq_current(void);

/* ---- command IDs ---- */
/* SEEKER_OK = new ID; SEEKER_DUPLICATE = seen with same contents (*status gets the stored status);
 * SEEKER_ERR_REUSED = seen with different contents. */
seeker_err_t seeker_cmd_lookup(const char *id, const uint8_t phash[SEEKER_PHASH_LEN], uint8_t *status);
seeker_err_t seeker_cmd_record(const char *id, const uint8_t phash[SEEKER_PHASH_LEN], uint8_t status);

#ifdef ESP_PLATFORM
/* ESP-IDF: fills cfg->store and cfg->mono_ms with the NVS backend (seeker_store_nvs.c). */
void seeker_safe_esp_config(seeker_config_t *cfg);
#endif

#ifdef __cplusplus
}
#endif
