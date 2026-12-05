/* Original QNX cluster service. It asks the bridge for the navigation speed limit.
 * Default mode waits with no deadline; --fixed bounds each wait and degrades. */
#include "partition.h"

static slog2_buffer_t heartbeat_log;

/* Liveness only: it shares nothing with the request path, so it keeps running during a hang. */
static void *heartbeat(void *unused)
{
    (void)unused;
    for (uint32_t n = 1;; ++n) {
        if (slog2f(heartbeat_log, 50, SLOG2_INFO, "heartbeat %u: cluster_svc alive", n) == -1)
            fail("slog2f");
        sleep_ms(1000);
    }
    return NULL;
}

static int request_limit(int coid, uint32_t id, int bounded, struct limit_msg *reply)
{
    static const uint64_t deadline_ns = 2000000000ULL;
    struct limit_msg request = {.type = GET_SPEED_LIMIT, .request_id = id};
    if (bounded && TimerTimeout(CLOCK_MONOTONIC, _NTO_TIMEOUT_SEND | _NTO_TIMEOUT_REPLY, NULL,
                                &deadline_ns, NULL) == -1)
        fail("TimerTimeout");
    return MsgSend(coid, &request, sizeof(request), reply, sizeof(*reply));
}

int main(int argc, char **argv)
{
    if (argc != 4 || (strcmp(argv[3], "unbounded") != 0 && strcmp(argv[3], "fixed") != 0))
        return EXIT_FAILURE;
    alarm(WATCHDOG_SECONDS);
    int fixed = strcmp(argv[3], "fixed") == 0;
    log_init("qnx_mcp_partition_cluster");
    heartbeat_log = register_log("qnx_mcp_partition_heartbeat", "heartbeat");
    int coid = ConnectAttach(0, number(argv[1]), number(argv[2]), _NTO_SIDE_CHANNEL, 0);
    if (coid == -1) fail("connect to ivi_bridge");
    start_thread(heartbeat, NULL);

    int degraded = 0, last_limit = -1;
    for (uint32_t id = 701; id < 701 + REQUESTS; ++id) {
        struct limit_msg reply;
        note(20, "speed-limit request %u sent%s", id, fixed ? " with a 2 s deadline" : "");
        if (request_limit(coid, id, fixed, &reply) == -1) {
            if (!fixed || errno != ETIMEDOUT) fail("bridge MsgSend");
            degraded = 1;
            warn_note(22, "speed-limit request %u timed out; navigation limit unavailable", id);
            printf("frame %u: limit %s\n", id, last_limit < 0 ? "--" : "stale");
        } else {
            last_limit = reply.speed_limit_kph;
            note(21, "speed-limit request %u answered: %d", id, last_limit);
            printf("frame %u: limit %d\n", id, last_limit);
        }
        fflush(stdout);
        sleep_ms(500);
    }
    return degraded ? EXIT_DEGRADED : EXIT_SUCCESS;
}
