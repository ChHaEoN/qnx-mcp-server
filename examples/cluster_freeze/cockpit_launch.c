/* Original supervisor: starts the cockpit services, waits for the cluster and stops the rest.
 * It logs a service that ends before the cluster to qnx_mcp_cluster_launch and checks the
 * last speed the cluster showed against the simulated vehicle's. */
#include <signal.h>
#include <sys/wait.h>

#include "cockpit.h"

/* Start ./program with a ready pipe and wait for the integer it reports. With keep_fd, the
 * pipe stays open for a later report and its read end is returned there. */
static pid_t start(const char *program, const char *a1, const char *a2, const char *a3,
                   const char *a4, const char *a5, int *ready_value, int *keep_fd)
{
    int ready[2];
    if (pipe(ready) == -1) fail("pipe");
    char fd_arg[16];
    snprintf(fd_arg, sizeof(fd_arg), "%d", ready[1]);
    pid_t pid = fork();
    if (pid == -1) fail("fork");
    if (pid == 0) {
        close(ready[0]);
        execl(program, program, fd_arg, a1, a2, a3, a4, a5, (char *)NULL);
        perror(program);
        _exit(127);
    }
    close(ready[1]);
    transfer_int(ready[0], ready_value, 0);
    if (keep_fd != NULL)
        *keep_fd = ready[0];
    else
        close(ready[0]);
    return pid;
}

static void reap(pid_t pid, int *status)
{
    while (waitpid(pid, status, 0) == -1)
        if (errno != EINTR) fail("waitpid");
}

struct service {
    const char *name;
    pid_t pid;
    int status;
    int ended; /* reaped before the cluster ended */
};

/* Reap children until the display ends; log any service that ends first. */
static int wait_for_display(pid_t display, struct service *services, size_t count)
{
    for (;;) {
        int status;
        pid_t pid = waitpid(-1, &status, 0);
        if (pid == -1) {
            if (errno == EINTR) continue;
            fail("waitpid");
        }
        if (pid == display) return status;
        for (size_t i = 0; i < count; ++i) {
            if (services[i].pid != pid) continue;
            services[i].ended = 1;
            services[i].status = status;
            if (WIFSIGNALED(status))
                note_at(SLOG2_ERROR, 90, "%s (pid %ld) ended by signal %d (%s)", services[i].name,
                        (long)pid, WTERMSIG(status), strsignal(WTERMSIG(status)));
            else
                note_at(SLOG2_ERROR, 91, "%s (pid %ld) exited with status %d", services[i].name,
                        (long)pid, WEXITSTATUS(status));
        }
    }
}

/* The last speed the display reported, or -1 if it ended without reporting. */
static int read_last_speed(int fd)
{
    int value;
    ssize_t n;
    do n = read(fd, &value, sizeof(value));
    while (n == -1 && errno == EINTR);
    close(fd);
    return n == (ssize_t)sizeof(value) ? value : -1;
}

static int is(const char *mode, const char *name)
{
    return strcmp(mode, name) == 0;
}

int main(int argc, char **argv)
{
    static const char *const modes[] = {"healthy", "fixed",        "crash", "crash-fixed",
                                        "starve",  "starve-fixed", "units", "units-fixed"};
    const char *mode = "fault";
    for (size_t i = 0; argc == 2 && i < sizeof(modes) / sizeof(modes[0]); ++i)
        if (strncmp(argv[1], "--", 2) == 0 && is(argv[1] + 2, modes[i])) mode = modes[i];
    if (argc > 2 || (argc == 2 && is(mode, "fault"))) {
        fprintf(stderr,
                "usage: %s [--healthy | --fixed | --crash | --crash-fixed | --starve |\n"
                "          --starve-fixed | --units | --units-fixed]\n",
                argv[0]);
        return EXIT_FAILURE;
    }
    /* Each process has its own watchdog; the supervisor outlives them to report the result. */
    alarm(LAUNCHER_WATCHDOG_SECONDS);
    log_init("qnx_mcp_cluster_launch");
    int radar_fails = is(mode, "fault") || is(mode, "fixed");
    const char *diag_mode = is(mode, "crash")          ? "raw_dtc"
                            : is(mode, "crash-fixed")  ? "raw_dtc_checked"
                            : is(mode, "starve")       ? "selftest"
                            : is(mode, "starve-fixed") ? "selftest_fixed"
                                                       : "normal";
    int units = is(mode, "units") || is(mode, "units-fixed");
    const char *config = units ? "cockpit.conf" : "-";

    int radar_chid, fusion_chid, diag_chid, display_ready, display_report;
    char radar_pid_arg[16], radar_chid_arg[16], fusion_pid_arg[16], fusion_chid_arg[16];
    char diag_pid_arg[16], diag_chid_arg[16], frames_arg[16];
    pid_t radar = start("./radar_svc", radar_fails ? "lose_frontend" : "healthy", NULL, NULL,
                        NULL, NULL, &radar_chid, NULL);
    snprintf(radar_pid_arg, sizeof(radar_pid_arg), "%ld", (long)radar);
    snprintf(radar_chid_arg, sizeof(radar_chid_arg), "%d", radar_chid);
    pid_t fusion = start("./vehicle_fusion", radar_pid_arg, radar_chid_arg,
                         is(mode, "fixed") ? "fixed" : "hold_lock", config,
                         is(mode, "units-fixed") ? "kmh_only" : "convert", &fusion_chid, NULL);
    snprintf(fusion_pid_arg, sizeof(fusion_pid_arg), "%ld", (long)fusion);
    snprintf(fusion_chid_arg, sizeof(fusion_chid_arg), "%d", fusion_chid);
    pid_t diag = start("./diag_svc", diag_mode, NULL, NULL, NULL, NULL, &diag_chid, NULL);
    snprintf(diag_pid_arg, sizeof(diag_pid_arg), "%ld", (long)diag);
    snprintf(diag_chid_arg, sizeof(diag_chid_arg), "%d", diag_chid);
    /* The crash and units runs keep the panel going for half the watchdog, so the cockpit can
     * be inspected while it runs; the other modes render 12 frames. */
    int long_run = strncmp(mode, "crash", 5) == 0 || units;
    snprintf(frames_arg, sizeof(frames_arg), "%d",
             long_run && WATCHDOG_SECONDS > 12 ? WATCHDOG_SECONDS : 12);
    pid_t display = start("./cluster_display", fusion_pid_arg, fusion_chid_arg, diag_pid_arg,
                          diag_chid_arg, frames_arg, &display_ready, &display_report);
    note(1, "cockpit started in %s mode: radar %ld, fusion %ld, diag %ld, display %ld", mode,
         (long)radar, (long)fusion, (long)diag, (long)display);
    printf("COCKPIT_READY mode=%s launcher=%ld radar=%ld radar_chid=%d fusion=%ld "
           "fusion_chid=%d diag=%ld diag_chid=%d display=%ld\n",
           mode, (long)getpid(), (long)radar, radar_chid, (long)fusion, fusion_chid,
           (long)diag, diag_chid, (long)display);
    fflush(stdout);

    struct service services[] = {
        {"radar_svc", radar, 0, 0}, {"vehicle_fusion", fusion, 0, 0}, {"diag_svc", diag, 0, 0}};
    enum { SERVICES = sizeof(services) / sizeof(services[0]) };
    int status = wait_for_display(display, services, SERVICES);
    int last_speed = read_last_speed(display_report);
    for (size_t i = 0; i < SERVICES; ++i)
        if (!services[i].ended) kill(services[i].pid, SIGTERM);
    for (size_t i = 0; i < SERVICES; ++i)
        if (!services[i].ended) reap(services[i].pid, &services[i].status);

    if (WIFSIGNALED(status)) {
        printf("DEMO_HANG cluster_display stopped updating and was ended by signal %d\n",
               WTERMSIG(status));
        return EXIT_FAILURE;
    }
    const struct service *d = &services[SERVICES - 1];
    if (d->ended && WIFSIGNALED(d->status)) {
        printf("DEMO_FAULT diag_svc crashed with signal %d\n", WTERMSIG(d->status));
        return EXIT_FAILURE;
    }
    if (WEXITSTATUS(status) == EXIT_DIAG_LOST) {
        puts("DEMO_FAULT diag_svc stopped answering");
        return EXIT_FAILURE;
    }
    if (WEXITSTATUS(status) == EXIT_LATE) {
        puts("DEMO_FAULT cluster_display starved of CPU; panel frames were late");
        return EXIT_FAILURE;
    }
    if ((WEXITSTATUS(status) == EXIT_SUCCESS || WEXITSTATUS(status) == EXIT_DEGRADED) &&
        last_speed != VEHICLE_TOP_KPH) {
        if (last_speed == (VEHICLE_TOP_KPH * 1000 + 804) / 1609)
            puts("DEMO_FAULT speed shown in mph under a km/h label");
        else
            printf("DEMO_FAULT panel showed %d km/h for a vehicle at %d km/h\n", last_speed,
                   VEHICLE_TOP_KPH);
        return EXIT_FAILURE;
    }
    if (WEXITSTATUS(status) == EXIT_SUCCESS) {
        puts("DEMO_OK cluster rendered every frame with live radar data");
        return EXIT_SUCCESS;
    }
    if (WEXITSTATUS(status) == EXIT_DEGRADED) {
        puts("DEMO_OK cluster rendered every frame; ADAS shown unavailable after the radar "
             "stopped answering");
        return EXIT_SUCCESS;
    }
    printf("DEMO_FAILED cluster_display exited with status %d\n", WEXITSTATUS(status));
    return EXIT_FAILURE;
}
