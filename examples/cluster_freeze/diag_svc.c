/* Diagnostics service: stores trouble codes from the diagnostic bus and answers the cluster's
 * GET_DTC poll. Modes: normal; raw_dtc (the gateway also forwards codes it cannot map);
 * raw_dtc_checked (the same input, stored by the fixed record_dtc_checked); selftest (a flash
 * self-test starts after a few seconds); selftest_fixed (the self-test on CPU 0, below the
 * cluster's priority). */
#include <sched.h>

#include "cockpit.h"

enum { DTC_FRAME_MS = 500, RAW_DTC_FRAME = 6 };
enum { SELFTEST_DELAY_MS = 2500, SELFTEST_PRIORITY = 20, SELFTEST_FIXED_PRIORITY = 8 };

/* Keeps the self-test off CPU 0, where the network stack runs. */
#define SELFTEST_RUNMASK 0x2u
/* Fixed: CPU 1 belongs to the cluster (CLUSTER_RUNMASK); the self-test yields to it. */
#define SELFTEST_FIXED_RUNMASK 0x1u
#define SELFTEST_SECONDS (WATCHDOG_SECONDS / 3 > 0 ? WATCHDOG_SECONDS / 3 : 1)

struct dtc_entry {
    const char *text;
    unsigned count;
};

/* The gateway sends each code as an index into this catalogue. */
static struct dtc_entry dtc_catalogue[] = {
    {"P0500 vehicle speed sensor", 0},        {"P0571 brake switch", 0},
    {"B1318 battery voltage low", 0},         {"C0035 wheel speed sensor front left", 0},
    {"U0100 lost communication with ECM", 0}, {"U0121 lost communication with ABS", 0},
};
enum { DTC_COUNT = sizeof(dtc_catalogue) / sizeof(dtc_catalogue[0]) };

struct dtc_frame {
    uint8_t ecu;
    uint32_t dtc;
};

static pthread_mutex_t dtc_lock = PTHREAD_MUTEX_INITIALIZER;
static int active_dtcs; /* protected by dtc_lock */
static int chid;
static int raw_dtc, checked, selftest_fixed;
static slog2_buffer_t selftest_log;

/* Simulated gateway: known codes arrive as catalogue indices. With raw forwarding on, one
 * frame carries a code the gateway could not map, as its raw 3-byte SAE value (U0141). */
static void receive_frame(unsigned n, struct dtc_frame *frame)
{
    frame->ecu = (uint8_t)(0x10 + n % 4);
    frame->dtc = raw_dtc && n == RAW_DTC_FRAME ? 0xC14100u : n % DTC_COUNT;
}

static void record_dtc(unsigned n, const struct dtc_frame *frame)
{
    note(60, "diag frame %u from ecu 0x%02x: dtc %#x", n, frame->ecu, frame->dtc);
    pthread_mutex_lock(&dtc_lock);
    struct dtc_entry *entry = &dtc_catalogue[frame->dtc];
    if (entry->count++ == 0) ++active_dtcs;
    pthread_mutex_unlock(&dtc_lock);
    note(61, "diag frame %u stored as %s", n, entry->text);
}

/* Fixed path: a code outside the catalogue is logged and dropped instead of indexed. */
static void record_dtc_checked(unsigned n, const struct dtc_frame *frame)
{
    if (frame->dtc >= DTC_COUNT) {
        warn_note(62, "diag frame %u from ecu 0x%02x: dtc %#x not in the catalogue; dropped", n,
                  frame->ecu, frame->dtc);
        return;
    }
    record_dtc(n, frame);
}

static void *dtc_bus(void *unused)
{
    (void)unused;
    for (unsigned n = 1;; ++n) {
        struct dtc_frame frame;
        sleep_ms(DTC_FRAME_MS);
        receive_frame(n, &frame);
        if (checked)
            record_dtc_checked(n, &frame);
        else
            record_dtc(n, &frame);
    }
    return NULL;
}

static uint64_t now_ns(void)
{
    struct timespec t;
    clock_gettime(CLOCK_MONOTONIC, &t);
    return (uint64_t)t.tv_sec * 1000000000ULL + (uint64_t)t.tv_nsec;
}

/* Flash self-test: checksums a simulated image for SELFTEST_SECONDS, then stops. */
static void *flash_selftest(void *unused)
{
    (void)unused;
    static unsigned char image[64 * 1024];
    sleep_ms(SELFTEST_DELAY_MS);
    unsigned mask = selftest_fixed ? SELFTEST_FIXED_RUNMASK : SELFTEST_RUNMASK;
    int priority = selftest_fixed ? SELFTEST_FIXED_PRIORITY : SELFTEST_PRIORITY;
    if (!set_runmask(mask)) {
        note_in(selftest_log, SLOG2_WARNING, 72, "flash self-test skipped: single CPU");
        return NULL;
    }
    struct sched_param param = {.sched_priority = priority};
    int error = pthread_setschedparam(pthread_self(), SCHED_RR, &param);
    if (error != 0) {
        errno = error;
        fail("self-test priority");
    }
    note_in(selftest_log, SLOG2_INFO, 70, "flash self-test started: priority %d, run mask %#x",
            priority, mask);
    uint64_t end = now_ns() + (uint64_t)SELFTEST_SECONDS * 1000000000ULL;
    uint32_t sum = 0;
    while (now_ns() < end)
        for (size_t i = 0; i < sizeof(image); ++i) sum = sum * 31u + image[i] + (uint32_t)i;
    note_in(selftest_log, SLOG2_INFO, 71, "flash self-test finished: checksum %#x", sum);
    return NULL;
}

static void *serve(void *unused)
{
    (void)unused;
    for (;;) {
        struct cockpit_msg msg;
        int rcvid = MsgReceive(chid, &msg, sizeof(msg), NULL);
        if (rcvid == -1) fail("diag MsgReceive");
        if (rcvid == 0) continue;
        if (msg.type == GET_DTC) {
            pthread_mutex_lock(&dtc_lock);
            msg.objects = active_dtcs;
            pthread_mutex_unlock(&dtc_lock);
        }
        if (MsgReply(rcvid, 0, &msg, sizeof(msg)) == -1) fail("diag MsgReply");
    }
    return NULL;
}

int main(int argc, char **argv)
{
    static const char *const modes[] = {"normal", "raw_dtc", "raw_dtc_checked", "selftest",
                                        "selftest_fixed"};
    int known = 0;
    for (size_t i = 0; argc == 3 && i < sizeof(modes) / sizeof(modes[0]); ++i)
        known |= strcmp(argv[2], modes[i]) == 0;
    if (!known) return EXIT_FAILURE;
    alarm(SERVICE_WATCHDOG_SECONDS);
    checked = strcmp(argv[2], "raw_dtc_checked") == 0;
    raw_dtc = checked || strcmp(argv[2], "raw_dtc") == 0;
    selftest_fixed = strcmp(argv[2], "selftest_fixed") == 0;
    log_init("qnx_mcp_cluster_diag");
    chid = ChannelCreate(0);
    if (chid == -1) fail("diag ChannelCreate");
    start_thread(serve, NULL, NULL);
    start_thread(dtc_bus, NULL, NULL);
    if (strncmp(argv[2], "selftest", 8) == 0) {
        selftest_log = register_log("qnx_mcp_cluster_selftest", "selftest");
        start_thread(flash_selftest, NULL, NULL);
    }
    report_ready(argv[1], chid);
    serve(NULL);
}
