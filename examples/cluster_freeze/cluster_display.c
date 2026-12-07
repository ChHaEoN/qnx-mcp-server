/* Original instrument-cluster client: renders a text panel every 500 ms and polls telltales.
 * Its threads run on the cluster's core (CLUSTER_RUNMASK). A telltale on the panel's bottom
 * border shows a lost diagnostics service or a frame rendered after its refresh deadline.
 * At the end it reports the last speed it showed on the ready pipe, for the launcher's check. */
#include "cockpit.h"

enum { REFRESH_MS = 500, LATE_MS = 1000 };

static int fusion_pid, fusion_chid, diag_pid, diag_chid;
static unsigned frames;
static volatile int stop_telltales;
static volatile int diag_lost; /* set by the telltale thread, read by the panel thread */
static int degraded, late, last_speed;

static int connect_to(int pid, int chid, const char *what)
{
    int coid = ConnectAttach(0, pid, chid, _NTO_SIDE_CHANNEL, 0);
    if (coid == -1) fail(what);
    return coid;
}

static int ask(int coid, uint16_t type, uint32_t id, struct cockpit_msg *reply)
{
    struct cockpit_msg msg = {.type = type, .request_id = id};
    return MsgSend(coid, &msg, sizeof(msg), reply, sizeof(*reply));
}

static long elapsed_ms(const struct timespec *from, const struct timespec *to)
{
    return (to->tv_sec - from->tv_sec) * 1000L + (to->tv_nsec - from->tv_nsec) / 1000000L;
}

static void render(unsigned frame, const struct cockpit_msg *s, int frame_late)
{
    char adas[32], telltale[32] = "", bottom[64];
    if (s->adas == ADAS_READY)
        snprintf(adas, sizeof(adas), "FCW ready, %d objects", (int)s->objects);
    else if (s->adas == ADAS_STARTING)
        snprintf(adas, sizeof(adas), "FCW starting");
    else
        snprintf(adas, sizeof(adas), "FCW UNAVAILABLE");
    if (diag_lost && frame_late)
        snprintf(telltale, sizeof(telltale), " DIAG LOST, FRAME LATE ");
    else if (diag_lost)
        snprintf(telltale, sizeof(telltale), " DIAG LOST ");
    else if (frame_late)
        snprintf(telltale, sizeof(telltale), " FRAME LATE ");
    /* Bottom border: 56 columns, with the telltale (if any) after 18 dashes. */
    size_t n = (size_t)snprintf(bottom, sizeof(bottom), "+%s%s",
                                telltale[0] ? "------------------" : "", telltale);
    while (n < 55) bottom[n++] = '-';
    bottom[n++] = '+';
    bottom[n] = '\0';
    printf("+------------------ CLUSTER frame %2u ------------------+\n"
           "|  SPEED %3d km/h   GEAR %c   ADAS %-21s|\n"
           "%s\n",
           frame, (int)s->speed_kph, (char)s->gear, adas, bottom);
    fflush(stdout);
}

static void *panel(void *unused)
{
    (void)unused;
    set_runmask(CLUSTER_RUNMASK);
    int coid = connect_to(fusion_pid, fusion_chid, "connect to vehicle_fusion");
    struct timespec previous, now;
    for (unsigned frame = 1; frame <= frames; ++frame) {
        struct cockpit_msg state;
        uint32_t id = 1000 + frame;
        note(10, "panel request %u sent to vehicle_fusion", id);
        if (ask(coid, GET_PANEL, id, &state) == -1) fail("panel MsgSend");
        clock_gettime(CLOCK_MONOTONIC, &now);
        int frame_late = frame > 1 && elapsed_ms(&previous, &now) > REFRESH_MS + LATE_MS;
        previous = now;
        if (frame_late)
            warn_note(12, "panel frame %u late: missed its %d ms refresh by more than %d ms",
                      frame, REFRESH_MS, LATE_MS);
        note(11, "panel request %u answered; frame %u rendered", id, frame);
        degraded |= state.adas == ADAS_UNAVAILABLE;
        late |= frame_late;
        last_speed = (int)state.speed_kph;
        render(frame, &state, frame_late);
        sleep_ms(REFRESH_MS);
    }
    return NULL;
}

static void *telltales(void *unused)
{
    (void)unused;
    set_runmask(CLUSTER_RUNMASK);
    int coid = connect_to(fusion_pid, fusion_chid, "connect to vehicle_fusion");
    int diag_coid = connect_to(diag_pid, diag_chid, "connect to diag_svc");
    for (uint32_t id = 2001; !stop_telltales; ++id) {
        struct cockpit_msg state;
        if (ask(coid, GET_TELLTALES, id, &state) == -1) fail("telltale MsgSend");
        if (!diag_lost && ask(diag_coid, GET_DTC, id, &state) == -1) {
            diag_lost = 1;
            warn_note(13, "diag_svc request %u failed (errno %d); DIAG telltale on", id, errno);
        }
        sleep_ms(REFRESH_MS);
    }
    return NULL;
}

int main(int argc, char **argv)
{
    if (argc != 7) return EXIT_FAILURE;
    alarm(WATCHDOG_SECONDS);
    fusion_pid = number(argv[2]);
    fusion_chid = number(argv[3]);
    diag_pid = number(argv[4]);
    diag_chid = number(argv[5]);
    frames = (unsigned)number(argv[6]);
    log_init("qnx_mcp_cluster_display");
    int ready_fd = number(argv[1]), ready = 0;
    if (ready_fd <= STDERR_FILENO) fail("ready descriptor");
    transfer_int(ready_fd, &ready, 1);

    pthread_t panel_thread, telltale_thread;
    start_thread(panel, NULL, &panel_thread);
    start_thread(telltales, NULL, &telltale_thread);
    int error = pthread_join(panel_thread, NULL);
    if (error == 0) {
        stop_telltales = 1;
        error = pthread_join(telltale_thread, NULL);
    }
    if (error != 0) {
        errno = error;
        fail("pthread_join");
    }
    transfer_int(ready_fd, &last_speed, 1);
    close(ready_fd);
    if (diag_lost) return EXIT_DIAG_LOST;
    if (late) return EXIT_LATE;
    return degraded ? EXIT_DEGRADED : EXIT_SUCCESS;
}
