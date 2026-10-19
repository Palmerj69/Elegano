/* Host tests for seeker_safe: memory store with failure and corruption injection. */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "seeker_safe.h"

/* ---------- memory store ---------- */
#define SLOTS 8
typedef struct {
    char key[16];
    uint8_t data[8192];
    size_t len;
    int used;
} slot_t;

static struct {
    slot_t s[SLOTS];
    int fail_save;  /* save returns error */
    int fail_load;  /* load returns error */
} M;

static slot_t *find(const char *key) {
    for (int i = 0; i < SLOTS; i++)
        if (M.s[i].used && strcmp(M.s[i].key, key) == 0) return &M.s[i];
    return NULL;
}

static int mem_load(void *ctx, const char *key, void *buf, size_t len) {
    (void)ctx;
    if (M.fail_load) return -1;
    slot_t *s = find(key);
    if (!s) return 1;
    if (s->len != len) return -1;
    memcpy(buf, s->data, len);
    return 0;
}

static int mem_save(void *ctx, const char *key, const void *buf, size_t len) {
    (void)ctx;
    if (M.fail_save || len > sizeof M.s[0].data) return -1;
    slot_t *s = find(key);
    for (int i = 0; !s && i < SLOTS; i++)
        if (!M.s[i].used) s = &M.s[i];
    if (!s) return -1;
    s->used = 1;
    strncpy(s->key, key, sizeof s->key - 1);
    memcpy(s->data, buf, len);
    s->len = len;
    return 0;
}

static void corrupt(const char *key) {
    slot_t *s = find(key);
    if (s) s->data[4] ^= 0x5A; /* inside the payload of every blob */
}

/* ---------- clock ---------- */
static uint64_t now_ms;
static uint64_t mono(void) { return now_ms; }

/* ---------- simulated outputs ---------- */
static int actuator_on, recorder_on;
static int stops_written_before_cut; /* must stay 0: outputs are cut before storage is touched */
static void cut_actuator(void *ctx) {
    (void)ctx;
    if (actuator_on && find("stops") != NULL) stops_written_before_cut = 1;
    actuator_on = 0;
}
static void cut_recorder(void *ctx) { (void)ctx; recorder_on = 0; }

static const seeker_cap_t CAPS[] = {
    {"sim.recorder", "record_entry", cut_recorder, NULL},
    {"sim.actuator", "pulse", cut_actuator, NULL},
};

/* Stand-ins for the mbedTLS ECDSA P-256 approval check. */
static bool verify_true(const uint8_t *a, size_t n, const char *m, const char *c, const char *id) {
    (void)a; (void)n; (void)m; (void)c; (void)id;
    return true;
}
static bool verify_false(const uint8_t *a, size_t n, const char *m, const char *c, const char *id) {
    (void)a; (void)n; (void)m; (void)c; (void)id;
    return false;
}

static seeker_err_t boot(seeker_verify_clear_fn v) {
    seeker_config_t cfg = {CAPS, 2, {mem_load, mem_save, NULL}, mono, v};
    return seeker_safe_init(&cfg);
}

static void wipe(void) {
    memset(&M, 0, sizeof M);
    now_ms = 1000;
    actuator_on = recorder_on = 1;
    stops_written_before_cut = 0;
}

/* ---------- tiny test harness ---------- */
static int failures, checks;
#define CHECK(cond) do { checks++; if (!(cond)) { failures++; \
    fprintf(stderr, "  FAIL %s:%d: %s\n", __FILE__, __LINE__, #cond); } } while (0)
#define RUN(fn) do { wipe(); printf("%s\n", #fn); fn(); } while (0)

static const uint8_t H1[SEEKER_PHASH_LEN] = {1};
static const uint8_t H2[SEEKER_PHASH_LEN] = {2};
static const uint8_t APPROVAL[4] = {1, 2, 3, 4};

/* ---------- tests ---------- */
static void not_initialized_means_stopped(void) {
    seeker_config_t bad = {0};
    CHECK(seeker_safe_init(&bad) == SEEKER_ERR_NOT_INIT);
    CHECK(seeker_is_stopped("sim.actuator", "pulse"));
    CHECK(seeker_stop_set("sim.actuator", "*") == SEEKER_ERR_NOT_INIT);
    CHECK(seeker_cap_permitted("sim.actuator", "pulse", 9999999999ull) == SEEKER_ERR_NOT_INIT);
}

static void stop_whole_dotted_module(void) {
    CHECK(boot(NULL) == SEEKER_OK);
    CHECK(seeker_stop_set("sim.actuator", "*") == SEEKER_OK);
    CHECK(actuator_on == 0);
    CHECK(stops_written_before_cut == 0);
    CHECK(seeker_is_stopped("sim.actuator", "pulse"));
    CHECK(!seeker_is_stopped("sim.recorder", "record_entry"));
    CHECK(recorder_on == 1);
    seeker_time_set(2000000000ull);
    CHECK(seeker_cap_permitted("sim.actuator", "pulse", 2000000600ull) == SEEKER_ERR_STOPPED);
    CHECK(seeker_cap_permitted("sim.recorder", "record_entry", 2000000600ull) == SEEKER_OK);
}

static void stop_single_capability(void) {
    CHECK(boot(NULL) == SEEKER_OK);
    CHECK(seeker_stop_set("sim.actuator", "pulse") == SEEKER_OK);
    CHECK(seeker_is_stopped("sim.actuator", "pulse"));
    CHECK(!seeker_is_stopped("sim.recorder", "record_entry"));
}

static void unknown_and_malformed_scopes_refused(void) {
    CHECK(boot(NULL) == SEEKER_OK);
    const char *mods[] = {"sim", "sim.actuator.pulse", "sim.recorde", "sim.recorder", "sim.recorder"};
    const char *caps[] = {"*", "*", "*", "pulse", "*x"};
    seeker_err_t want[] = {SEEKER_ERR_UNKNOWN_SCOPE, SEEKER_ERR_UNKNOWN_SCOPE, SEEKER_ERR_UNKNOWN_SCOPE,
                           SEEKER_ERR_UNKNOWN_SCOPE, SEEKER_ERR_MALFORMED};
    for (int i = 0; i < 5; i++) CHECK(seeker_stop_set(mods[i], caps[i]) == want[i]);
    const char *bad_mods[] = {"sim.recorder/pulse", "sim.recorder ", " sim.recorder", "Sim.Recorder",
                              "sim..recorder", ".sim", "sim.", "", "abcdefghijklmnopqrstuvwxyzabcdefg"};
    for (size_t i = 0; i < sizeof bad_mods / sizeof *bad_mods; i++)
        CHECK(seeker_stop_set(bad_mods[i], "*") == SEEKER_ERR_MALFORMED);
    CHECK(seeker_stop_set("*", "pulse") == SEEKER_ERR_MALFORMED);
    CHECK(seeker_stop_set(NULL, "*") == SEEKER_ERR_MALFORMED);
    CHECK(seeker_stop_count() == 0);
    CHECK(actuator_on == 1 && recorder_on == 1); /* refused stops have no side effects */
    CHECK(find("stops") == NULL);                /* and nothing was written */
}

static void stop_survives_power_cycle(void) {
    CHECK(boot(NULL) == SEEKER_OK);
    CHECK(seeker_stop_set("sim.actuator", "*") == SEEKER_OK);
    actuator_on = 1; /* power cycle: output comes back on at boot */
    CHECK(boot(NULL) == SEEKER_OK);
    CHECK(actuator_on == 0); /* init re-applied the safe response */
    CHECK(seeker_is_stopped("sim.actuator", "pulse"));
    CHECK(!seeker_time_known());
}

static void corrupt_stops_fail_closed(void) {
    CHECK(boot(NULL) == SEEKER_OK);
    CHECK(seeker_stop_set("sim.actuator", "pulse") == SEEKER_OK);
    corrupt("stops");
    actuator_on = recorder_on = 1;
    CHECK(boot(NULL) == SEEKER_ERR_CORRUPT);
    CHECK(seeker_is_stopped("sim.recorder", "record_entry"));
    CHECK(seeker_is_stopped("sim.actuator", "pulse"));
    CHECK(actuator_on == 0 && recorder_on == 0);
}

static void unreadable_storage_fails_closed(void) {
    CHECK(boot(NULL) == SEEKER_OK);
    CHECK(seeker_stop_set("sim.actuator", "pulse") == SEEKER_OK);
    M.fail_load = 1;
    CHECK(boot(NULL) == SEEKER_ERR_CORRUPT);
    CHECK(seeker_is_stopped("sim.recorder", "record_entry"));
}

static void save_failure_still_stops(void) {
    CHECK(boot(NULL) == SEEKER_OK);
    M.fail_save = 1;
    CHECK(seeker_stop_set("sim.actuator", "*") == SEEKER_ERR_STORAGE);
    CHECK(actuator_on == 0);                        /* output cut anyway */
    CHECK(seeker_is_stopped("sim.actuator", "pulse")); /* still stopped in RAM */
}

static void full_table_widens_to_node_stop(void) {
    static char names[20][SEEKER_NAME_MAX];
    static seeker_cap_t many[20];
    for (int i = 0; i < 20; i++) {
        snprintf(names[i], SEEKER_NAME_MAX, "sim.m%d", i);
        many[i] = (seeker_cap_t){names[i], "run", NULL, NULL};
    }
    seeker_config_t cfg = {many, 20, {mem_load, mem_save, NULL}, mono, NULL};
    CHECK(seeker_safe_init(&cfg) == SEEKER_OK);
    for (int i = 0; i < 3; i++) CHECK(seeker_stop_set("sim.m0", "run") == SEEKER_OK);
    CHECK(seeker_stop_count() == 1); /* repeats don't use extra slots */
    for (int i = 1; i < SEEKER_MAX_STOPS; i++) CHECK(seeker_stop_set(names[i], "*") == SEEKER_OK);
    CHECK(seeker_stop_count() == SEEKER_MAX_STOPS);
    CHECK(!seeker_is_stopped("sim.m19", "run"));
    CHECK(seeker_stop_set("sim.m17", "*") == SEEKER_OK); /* table full: widen, never drop */
    CHECK(seeker_stop_count() == 1);
    CHECK(seeker_is_stopped("sim.m19", "run"));
    CHECK(seeker_safe_init(&cfg) == SEEKER_OK); /* the widened stop persisted */
    CHECK(seeker_is_stopped("sim.m19", "run"));
}

static void time_unknown_until_set(void) {
    CHECK(boot(NULL) == SEEKER_OK);
    CHECK(seeker_cap_permitted("sim.recorder", "record_entry", 9999999999ull) == SEEKER_ERR_TIME_UNKNOWN);
    seeker_time_set(2000000000ull);
    CHECK(seeker_cap_permitted("sim.recorder", "record_entry", 2000000010ull) == SEEKER_OK);
    now_ms += 11000; /* 11 seconds later on the monotonic clock */
    CHECK(seeker_cap_permitted("sim.recorder", "record_entry", 2000000010ull) == SEEKER_ERR_EXPIRED);
    CHECK(seeker_cap_permitted("sim.recorder", "*", 2000000010ull) == SEEKER_ERR_MALFORMED);
    CHECK(seeker_cap_permitted("sim.recorder", "pulse", 2000000010ull) == SEEKER_ERR_UNKNOWN_SCOPE);
}

static void revocation_seq_monotonic(void) {
    CHECK(boot(NULL) == SEEKER_OK);
    CHECK(seeker_revseq_accept(3) == SEEKER_OK);
    CHECK(seeker_revseq_accept(2) == SEEKER_ERR_ROLLBACK);
    CHECK(seeker_revseq_accept(3) == SEEKER_OK);
    CHECK(boot(NULL) == SEEKER_OK);
    CHECK(seeker_revseq_current() == 3);
    CHECK(seeker_revseq_accept(1) == SEEKER_ERR_ROLLBACK);
    CHECK(seeker_revseq_accept(4) == SEEKER_OK);
    corrupt("revseq");
    CHECK(boot(NULL) == SEEKER_ERR_CORRUPT);
    CHECK(seeker_revseq_accept(5) == SEEKER_ERR_ROLLBACK); /* corrupt: refuse until re-provisioned */
    CHECK(seeker_is_stopped("sim.recorder", "record_entry"));
}

static void command_ring(void) {
    uint8_t st = 0;
    CHECK(boot(NULL) == SEEKER_OK);
    CHECK(seeker_cmd_lookup("cmd-1", H1, &st) == SEEKER_OK);
    CHECK(seeker_cmd_record("cmd-1", H1, 7) == SEEKER_OK);
    CHECK(seeker_cmd_lookup("cmd-1", H1, &st) == SEEKER_DUPLICATE && st == 7);
    CHECK(seeker_cmd_lookup("cmd-1", H2, &st) == SEEKER_ERR_REUSED);
    CHECK(seeker_cmd_record("cmd-1", H2, 1) == SEEKER_ERR_REUSED);
    CHECK(seeker_cmd_lookup("bad id", H1, &st) == SEEKER_ERR_MALFORMED);
    CHECK(boot(NULL) == SEEKER_OK); /* survives reboot */
    CHECK(seeker_cmd_lookup("cmd-1", H1, &st) == SEEKER_DUPLICATE && st == 7);
    char id[24];
    for (int i = 0; i < SEEKER_CMD_RING; i++) {
        snprintf(id, sizeof id, "fill-%d", i);
        CHECK(seeker_cmd_record(id, H1, 0) == SEEKER_OK);
    }
    CHECK(seeker_cmd_lookup("cmd-1", H1, &st) == SEEKER_OK); /* evicted: known limit, see README */
}

static void clear_needs_owner_approval(void) {
    CHECK(boot(NULL) == SEEKER_OK);
    CHECK(seeker_stop_set("sim.actuator", "*") == SEEKER_OK);
    CHECK(seeker_stop_clear("sim.actuator", "*", "clr-1", APPROVAL, sizeof APPROVAL) == SEEKER_ERR_APPROVAL);
    CHECK(boot(verify_false) == SEEKER_OK);
    CHECK(seeker_stop_clear("sim.actuator", "*", "clr-1", APPROVAL, sizeof APPROVAL) == SEEKER_ERR_APPROVAL);
    CHECK(seeker_is_stopped("sim.actuator", "pulse"));
    CHECK(boot(verify_true) == SEEKER_OK);
    CHECK(seeker_stop_clear("sim.actuator", "*", "clr-1", NULL, 0) == SEEKER_ERR_APPROVAL);
    CHECK(seeker_stop_clear("sim.actuato", "*", "clr-1", APPROVAL, sizeof APPROVAL) == SEEKER_ERR_UNKNOWN_SCOPE);
    CHECK(seeker_stop_clear("sim.actuator", "*", "clr-1", APPROVAL, sizeof APPROVAL) == SEEKER_OK);
    CHECK(!seeker_is_stopped("sim.actuator", "pulse"));
    CHECK(boot(NULL) == SEEKER_OK); /* the clear persisted too */
    CHECK(!seeker_is_stopped("sim.actuator", "pulse"));
}

int main(void) {
    RUN(not_initialized_means_stopped);
    RUN(stop_whole_dotted_module);
    RUN(stop_single_capability);
    RUN(unknown_and_malformed_scopes_refused);
    RUN(stop_survives_power_cycle);
    RUN(corrupt_stops_fail_closed);
    RUN(unreadable_storage_fails_closed);
    RUN(save_failure_still_stops);
    RUN(full_table_widens_to_node_stop);
    RUN(time_unknown_until_set);
    RUN(revocation_seq_monotonic);
    RUN(command_ring);
    RUN(clear_needs_owner_approval);
    printf("\n%d checks, %d failures\n", checks, failures);
    return failures ? 1 : 0;
}
