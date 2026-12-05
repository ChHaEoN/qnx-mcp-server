/* Shared helpers for the original cross-partition hang sample. Build and run manually. */
#ifndef QNX_MCP_PARTITION_H
#define QNX_MCP_PARTITION_H

#include <errno.h>
#include <limits.h>
#include <pthread.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/neutrino.h>
#include <sys/slog2.h>
#include <time.h>
#include <unistd.h>

#ifndef WATCHDOG_SECONDS
#define WATCHDOG_SECONDS 30
#endif

_Static_assert(WATCHDOG_SECONDS > 0 && WATCHDOG_SECONDS <= 900,
               "watchdog must be between 1 and 900 seconds");

/* The cluster service's watchdog ends a stuck run first; the bridge and launcher outlive it. */
#define BRIDGE_WATCHDOG_SECONDS (WATCHDOG_SECONDS + 3)
#define LAUNCHER_WATCHDOG_SECONDS (WATCHDOG_SECONDS + 5)

enum { GET_SPEED_LIMIT = 0x5001, EXIT_DEGRADED = 10, REQUESTS = 6 };

struct limit_msg {
    uint16_t type;
    uint16_t reserved;
    uint32_t request_id;
    int32_t speed_limit_kph;
};

static slog2_buffer_t phase_log;

static inline void fail(const char *operation)
{
    perror(operation);
    exit(EXIT_FAILURE);
}

/* One buffer set per stream, so a buffer-set filter is not flooded by heartbeats. */
static inline slog2_buffer_t register_log(const char *buffer_set, const char *buffer_name)
{
    slog2_buffer_set_config_t cfg = {0};
    slog2_buffer_t buffer;
    cfg.buffer_set_name = buffer_set;
    cfg.num_buffers = 1;
    cfg.verbosity_level = SLOG2_INFO;
    cfg.buffer_config[0].buffer_name = buffer_name;
    cfg.buffer_config[0].num_pages = 1;
    if (slog2_register(&cfg, &buffer, 0) == -1) fail("slog2_register");
    return buffer;
}

static inline void log_init(const char *buffer_set)
{
    phase_log = register_log(buffer_set, "phase");
}

/* Phase markers carry request IDs, so the QNX side can be correlated with the
 * responder's own log across the partition boundary. Faults use SLOG2_WARNING. */
#define note_at(severity, code, ...)                                  \
    do {                                                              \
        if (slog2f(phase_log, (code), (severity), __VA_ARGS__) == -1) \
            fail("slog2f");                                           \
    } while (0)
#define note(code, ...) note_at(SLOG2_INFO, code, __VA_ARGS__)
#define warn_note(code, ...) note_at(SLOG2_WARNING, code, __VA_ARGS__)

static inline int number(const char *text)
{
    char *end;
    errno = 0;
    long n = strtol(text, &end, 10);
    if (errno || text == end || *end || n < 0 || n > INT_MAX) {
        fprintf(stderr, "invalid numeric argument\n");
        exit(EXIT_FAILURE);
    }
    return (int)n;
}

static inline void sleep_ms(long ms)
{
    struct timespec t = {ms / 1000, (ms % 1000) * 1000000L};
    while (nanosleep(&t, &t) == -1 && errno == EINTR) {
    }
}

static inline void start_thread(void *(*body)(void *), void *arg)
{
    pthread_t thread;
    int error = pthread_create(&thread, NULL, body, arg);
    if (error != 0) {
        errno = error;
        fail("pthread_create");
    }
}

#endif
