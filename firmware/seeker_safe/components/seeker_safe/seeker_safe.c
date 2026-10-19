/*
 * seeker_safe.c — platform-independent Seeker Safe node enforcement.
 * See seeker_safe.h for the rules. No dynamic allocation; fixed-size state.
 */
#include "seeker_safe.h"

#include <string.h>

#define STOPS_KEY "stops"
#define REVSEQ_KEY "revseq"
#define CMDS_KEY "cmds"
#define BLOB_MAGIC 0x53534631u /* "SSF1" */
#define WILDCARD "*"

typedef struct {
    char module[SEEKER_NAME_MAX];
    char capability[SEEKER_NAME_MAX];
} stop_entry_t;

typedef struct {
    uint32_t magic;
    uint32_t count;
    stop_entry_t entries[SEEKER_MAX_STOPS];
    uint32_t crc;
} stops_blob_t;

typedef struct {
    uint32_t magic;
    uint32_t seq;
    uint32_t crc;
} revseq_blob_t;

typedef struct {
    char id[SEEKER_CMD_ID_MAX];
    uint8_t phash[SEEKER_PHASH_LEN];
    uint8_t status;
    uint8_t used;
} cmd_entry_t;

typedef struct {
    uint32_t magic;
    uint32_t next;
    cmd_entry_t entries[SEEKER_CMD_RING];
    uint32_t crc;
} cmds_blob_t;

static struct {
    bool init;
    seeker_config_t cfg;
    stops_blob_t stops;
    revseq_blob_t rev;
    cmds_blob_t cmds;
    bool time_known;
    int64_t unix_minus_mono_ms;
} S;

/* ---------- CRC-32 (IEEE), bitwise: small and good enough to detect corruption ---------- */
static uint32_t crc32(const void *data, size_t len) {
    const uint8_t *p = (const uint8_t *)data;
    uint32_t c = 0xFFFFFFFFu;
    while (len--) {
        c ^= *p++;
        for (int k = 0; k < 8; k++) c = (c >> 1) ^ (0xEDB88320u & (0u - (c & 1u)));
    }
    return ~c;
}

/* ---------- names (same rules as elegana/authority.py) ---------- */
static bool is_lower_alnum(char ch) { return (ch >= 'a' && ch <= 'z') || (ch >= '0' && ch <= '9'); }

bool seeker_valid_capability(const char *s) {
    if (!s || !*s) return false;
    size_t n = strlen(s);
    if (n >= SEEKER_NAME_MAX || !is_lower_alnum(s[0])) return false;
    for (size_t i = 1; i < n; i++)
        if (!is_lower_alnum(s[i]) && s[i] != '_') return false;
    return true;
}

bool seeker_valid_module(const char *s) {
    if (!s || !*s) return false;
    size_t n = strlen(s);
    if (n >= SEEKER_NAME_MAX) return false;
    bool seg_start = true;
    for (size_t i = 0; i < n; i++) {
        char ch = s[i];
        if (ch == '.') {
            if (seg_start) return false; /* empty segment: "..", ".x" */
            seg_start = true;
            continue;
        }
        if (seg_start) {
            if (!is_lower_alnum(ch)) return false;
            seg_start = false;
        } else if (!is_lower_alnum(ch) && ch != '_' && ch != '-') {
            return false;
        }
    }
    return !seg_start; /* no trailing dot */
}

static bool is_wild(const char *s) { return s && strcmp(s, WILDCARD) == 0; }

seeker_err_t seeker_scope_resolve(const char *module, const char *capability) {
    if (!S.init) return SEEKER_ERR_NOT_INIT;
    if (!module || !capability) return SEEKER_ERR_MALFORMED;
    if (is_wild(module)) return is_wild(capability) ? SEEKER_OK : SEEKER_ERR_MALFORMED;
    if (!seeker_valid_module(module)) return SEEKER_ERR_MALFORMED;
    if (!is_wild(capability) && !seeker_valid_capability(capability)) return SEEKER_ERR_MALFORMED;
    for (size_t i = 0; i < S.cfg.n_caps; i++) {
        if (strcmp(S.cfg.caps[i].module, module) != 0) continue;
        if (is_wild(capability) || strcmp(S.cfg.caps[i].capability, capability) == 0) return SEEKER_OK;
    }
    return SEEKER_ERR_UNKNOWN_SCOPE;
}

/* ---------- stop matching ---------- */
static bool entry_covers(const stop_entry_t *e, const char *module, const char *capability) {
    if (is_wild(e->module)) return true;
    if (strcmp(e->module, module) != 0) return false;
    return is_wild(e->capability) || strcmp(e->capability, capability) == 0;
}

bool seeker_is_stopped(const char *module, const char *capability) {
    if (!S.init) return true; /* not initialized: treat as stopped */
    for (uint32_t i = 0; i < S.stops.count; i++)
        if (entry_covers(&S.stops.entries[i], module, capability)) return true;
    return false;
}

size_t seeker_stop_count(void) { return S.init ? S.stops.count : 0; }

static void apply_safe_responses(const char *module, const char *capability) {
    for (size_t i = 0; i < S.cfg.n_caps; i++) {
        const seeker_cap_t *c = &S.cfg.caps[i];
        bool hit = is_wild(module) ||
                   (strcmp(c->module, module) == 0 && (is_wild(capability) || strcmp(c->capability, capability) == 0));
        if (hit && c->safe_response) c->safe_response(c->ctx);
    }
}

static void apply_all_stopped(void) {
    for (uint32_t i = 0; i < S.stops.count; i++)
        apply_safe_responses(S.stops.entries[i].module, S.stops.entries[i].capability);
}

static void set_global_stop_in_ram(void) {
    memset(&S.stops, 0, sizeof S.stops);
    S.stops.magic = BLOB_MAGIC;
    S.stops.count = 1;
    strcpy(S.stops.entries[0].module, WILDCARD);
    strcpy(S.stops.entries[0].capability, WILDCARD);
}

/* ---------- persistence with read-back ---------- */
static seeker_err_t save_verified(const char *key, void *blob, size_t len, uint32_t *crc_field, size_t crc_off) {
    *crc_field = crc32(blob, crc_off);
    if (S.cfg.store.save(S.cfg.store.ctx, key, blob, len) != 0) return SEEKER_ERR_STORAGE;
    /* Read back into a scratch copy and compare byte for byte. */
    static uint8_t scratch[sizeof(cmds_blob_t) > sizeof(stops_blob_t) ? sizeof(cmds_blob_t) : sizeof(stops_blob_t)];
    if (len > sizeof scratch) return SEEKER_ERR_STORAGE;
    if (S.cfg.store.load(S.cfg.store.ctx, key, scratch, len) != 0) return SEEKER_ERR_STORAGE;
    return memcmp(scratch, blob, len) == 0 ? SEEKER_OK : SEEKER_ERR_STORAGE;
}

static seeker_err_t save_stops(void) {
    return save_verified(STOPS_KEY, &S.stops, sizeof S.stops, &S.stops.crc, offsetof(stops_blob_t, crc));
}

/* ---------- init ---------- */
seeker_err_t seeker_safe_init(const seeker_config_t *cfg) {
    memset(&S, 0, sizeof S);
    if (!cfg || !cfg->caps || !cfg->store.load || !cfg->store.save || !cfg->mono_ms) return SEEKER_ERR_NOT_INIT;
    for (size_t i = 0; i < cfg->n_caps; i++)
        if (!seeker_valid_module(cfg->caps[i].module) || !seeker_valid_capability(cfg->caps[i].capability))
            return SEEKER_ERR_MALFORMED; /* a bad manifest is a build error, not a runtime guess */
    S.cfg = *cfg;
    S.init = true;
    seeker_err_t result = SEEKER_OK;

    /* Stops: missing = first boot (empty). Unreadable or corrupt = fail closed. */
    int r = cfg->store.load(cfg->store.ctx, STOPS_KEY, &S.stops, sizeof S.stops);
    if (r == 1) {
        memset(&S.stops, 0, sizeof S.stops);
        S.stops.magic = BLOB_MAGIC;
    } else if (r != 0 || S.stops.magic != BLOB_MAGIC || S.stops.count > SEEKER_MAX_STOPS ||
               S.stops.crc != crc32(&S.stops, offsetof(stops_blob_t, crc))) {
        set_global_stop_in_ram();
        result = SEEKER_ERR_CORRUPT;
    }
    apply_all_stopped();

    /* Revocation sequence: corrupt storage cannot be trusted to prevent rollback. */
    r = cfg->store.load(cfg->store.ctx, REVSEQ_KEY, &S.rev, sizeof S.rev);
    if (r == 1) {
        S.rev.magic = BLOB_MAGIC;
        S.rev.seq = 0;
    } else if (r != 0 || S.rev.magic != BLOB_MAGIC || S.rev.crc != crc32(&S.rev, offsetof(revseq_blob_t, crc))) {
        S.rev.magic = BLOB_MAGIC;
        S.rev.seq = UINT32_MAX; /* refuse every list until re-provisioned */
        set_global_stop_in_ram();
        apply_all_stopped();
        result = SEEKER_ERR_CORRUPT;
    }

    /* Command ring: corrupt = forget, but stay stopped so nothing replays unnoticed. */
    r = cfg->store.load(cfg->store.ctx, CMDS_KEY, &S.cmds, sizeof S.cmds);
    if (r == 1) {
        memset(&S.cmds, 0, sizeof S.cmds);
        S.cmds.magic = BLOB_MAGIC;
    } else if (r != 0 || S.cmds.magic != BLOB_MAGIC || S.cmds.next >= SEEKER_CMD_RING ||
               S.cmds.crc != crc32(&S.cmds, offsetof(cmds_blob_t, crc))) {
        memset(&S.cmds, 0, sizeof S.cmds);
        S.cmds.magic = BLOB_MAGIC;
        set_global_stop_in_ram();
        apply_all_stopped();
        result = SEEKER_ERR_CORRUPT;
    }

    S.time_known = false; /* never trust time across a reboot */
    return result;
}

/* ---------- stop set / clear ---------- */
seeker_err_t seeker_stop_set(const char *module, const char *capability) {
    if (!S.init) return SEEKER_ERR_NOT_INIT;
    seeker_err_t e = seeker_scope_resolve(module, capability);
    if (e != SEEKER_OK) return e; /* refused loudly, nothing acknowledged */

    apply_safe_responses(module, capability); /* 1. cut outputs first */

    /* 2. record in RAM (always effective even if storage fails) */
    bool exists = false;
    for (uint32_t i = 0; i < S.stops.count; i++)
        if (strcmp(S.stops.entries[i].module, module) == 0 && strcmp(S.stops.entries[i].capability, capability) == 0)
            exists = true;
    if (!exists) {
        if (S.stops.count >= SEEKER_MAX_STOPS) {
            set_global_stop_in_ram(); /* table full: widen to a node-wide stop, never drop one */
            apply_all_stopped();
        } else {
            stop_entry_t *n = &S.stops.entries[S.stops.count++];
            memset(n, 0, sizeof *n);
            strncpy(n->module, module, SEEKER_NAME_MAX - 1);
            strncpy(n->capability, capability, SEEKER_NAME_MAX - 1);
        }
    }
    /* 3. persist and read back */
    return save_stops();
}

seeker_err_t seeker_stop_clear(const char *module, const char *capability, const char *request_id,
                               const uint8_t *approval, size_t approval_len) {
    if (!S.init) return SEEKER_ERR_NOT_INIT;
    seeker_err_t e = seeker_scope_resolve(module, capability);
    if (e != SEEKER_OK) return e;
    if (!S.cfg.verify_clear || !request_id || !approval ||
        !S.cfg.verify_clear(approval, approval_len, module, capability, request_id))
        return SEEKER_ERR_APPROVAL;

    /* Remove exactly the matching entry. A node-wide "*" clear removes everything. */
    uint32_t w = 0;
    for (uint32_t i = 0; i < S.stops.count; i++) {
        stop_entry_t *s = &S.stops.entries[i];
        bool remove = is_wild(module) ||
                      (strcmp(s->module, module) == 0 && strcmp(s->capability, capability) == 0);
        if (!remove) S.stops.entries[w++] = *s;
    }
    for (uint32_t i = w; i < S.stops.count; i++) memset(&S.stops.entries[i], 0, sizeof(stop_entry_t));
    S.stops.count = w;
    return save_stops();
}

/* ---------- time ---------- */
void seeker_time_set(uint64_t unix_seconds) {
    if (!S.init) return;
    S.unix_minus_mono_ms = (int64_t)(unix_seconds * 1000ull) - (int64_t)S.cfg.mono_ms();
    S.time_known = true;
}

bool seeker_time_known(void) { return S.init && S.time_known; }

uint64_t seeker_time_now(void) {
    if (!seeker_time_known()) return 0;
    return (uint64_t)((int64_t)S.cfg.mono_ms() + S.unix_minus_mono_ms) / 1000ull;
}

seeker_err_t seeker_cap_permitted(const char *module, const char *capability, uint64_t grant_expires_unix) {
    if (!S.init) return SEEKER_ERR_NOT_INIT;
    seeker_err_t e = seeker_scope_resolve(module, capability);
    if (e != SEEKER_OK || is_wild(module) || is_wild(capability)) return e == SEEKER_OK ? SEEKER_ERR_MALFORMED : e;
    if (seeker_is_stopped(module, capability)) return SEEKER_ERR_STOPPED;
    if (!seeker_time_known()) return SEEKER_ERR_TIME_UNKNOWN;
    if (seeker_time_now() >= grant_expires_unix) return SEEKER_ERR_EXPIRED;
    return SEEKER_OK;
}

/* ---------- revocations ---------- */
seeker_err_t seeker_revseq_accept(uint32_t seq) {
    if (!S.init) return SEEKER_ERR_NOT_INIT;
    if (S.rev.seq == UINT32_MAX || seq < S.rev.seq) return SEEKER_ERR_ROLLBACK;
    if (seq == S.rev.seq) return SEEKER_OK;
    uint32_t old = S.rev.seq;
    S.rev.seq = seq;
    seeker_err_t e = save_verified(REVSEQ_KEY, &S.rev, sizeof S.rev, &S.rev.crc, offsetof(revseq_blob_t, crc));
    if (e != SEEKER_OK) S.rev.seq = old > seq ? old : seq; /* RAM still moves forward, never back */
    return e;
}

uint32_t seeker_revseq_current(void) { return S.rev.seq; }

/* ---------- command IDs ---------- */
static bool valid_cmd_id(const char *id) {
    if (!id || !*id) return false;
    size_t n = strlen(id);
    if (n >= SEEKER_CMD_ID_MAX) return false;
    for (size_t i = 0; i < n; i++) {
        char c = id[i];
        if (!(is_lower_alnum(c) || (c >= 'A' && c <= 'Z') || c == '-' || c == '_' || c == '.' || c == ':'))
            return false;
    }
    return true;
}

seeker_err_t seeker_cmd_lookup(const char *id, const uint8_t phash[SEEKER_PHASH_LEN], uint8_t *status) {
    if (!S.init) return SEEKER_ERR_NOT_INIT;
    if (!valid_cmd_id(id) || !phash) return SEEKER_ERR_MALFORMED;
    for (int i = 0; i < SEEKER_CMD_RING; i++) {
        const cmd_entry_t *c = &S.cmds.entries[i];
        if (!c->used || strcmp(c->id, id) != 0) continue;
        if (memcmp(c->phash, phash, SEEKER_PHASH_LEN) != 0) return SEEKER_ERR_REUSED;
        if (status) *status = c->status;
        return SEEKER_DUPLICATE;
    }
    return SEEKER_OK;
}

seeker_err_t seeker_cmd_record(const char *id, const uint8_t phash[SEEKER_PHASH_LEN], uint8_t status) {
    if (!S.init) return SEEKER_ERR_NOT_INIT;
    uint8_t st;
    seeker_err_t e = seeker_cmd_lookup(id, phash, &st);
    if (e == SEEKER_DUPLICATE) return SEEKER_OK;
    if (e != SEEKER_OK) return e;
    cmd_entry_t *c = &S.cmds.entries[S.cmds.next];
    memset(c, 0, sizeof *c);
    strncpy(c->id, id, SEEKER_CMD_ID_MAX - 1);
    memcpy(c->phash, phash, SEEKER_PHASH_LEN);
    c->status = status;
    c->used = 1;
    S.cmds.next = (S.cmds.next + 1) % SEEKER_CMD_RING;
    return save_verified(CMDS_KEY, &S.cmds, sizeof S.cmds, &S.cmds.crc, offsetof(cmds_blob_t, crc));
}
