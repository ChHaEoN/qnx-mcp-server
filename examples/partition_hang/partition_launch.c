/* Original launcher for the QNX side: starts ivi_bridge, then cluster_svc, and reports
 * DEMO_OK, DEMO_DEGRADED or DEMO_HANG. The responder runs in the other partition. */
#include "partition.h"

#include <signal.h>
#include <spawn.h>
#include <sys/wait.h>

extern char **environ;

static pid_t start(char *const argv[])
{
    pid_t pid;
    int error = posix_spawn(&pid, argv[0], NULL, NULL, argv, environ);
    if (error != 0) {
        errno = error;
        fail(argv[0]);
    }
    return pid;
}

int main(int argc, char **argv)
{
    int fixed = argc == 4 && strcmp(argv[3], "--fixed") == 0;
    if (argc != 3 && !fixed) {
        fprintf(stderr, "usage: partition_launch RESPONDER_IPV4 PORT [--fixed]\n");
        return EXIT_FAILURE;
    }
    alarm(LAUNCHER_WATCHDOG_SECONDS);
    int ready[2];
    if (pipe(ready) == -1) fail("pipe");
    char fd_text[16], pid_text[16], chid_text[16];
    snprintf(fd_text, sizeof(fd_text), "%d", ready[1]);
    char *bridge_argv[] = {"./ivi_bridge", fd_text, argv[1], argv[2], NULL};
    pid_t bridge = start(bridge_argv);
    close(ready[1]);
    int chid;
    if (read(ready[0], &chid, sizeof(chid)) != (ssize_t)sizeof(chid)) {
        fprintf(stderr, "ivi_bridge did not start\n");
        kill(bridge, SIGTERM);
        return EXIT_FAILURE;
    }
    close(ready[0]);
    snprintf(pid_text, sizeof(pid_text), "%d", (int)bridge);
    snprintf(chid_text, sizeof(chid_text), "%d", chid);
    char *cluster_argv[] = {"./cluster_svc", pid_text, chid_text, fixed ? "fixed" : "unbounded",
                            NULL};
    pid_t cluster = start(cluster_argv);

    int status;
    while (waitpid(cluster, &status, 0) == -1)
        if (errno != EINTR) fail("waitpid");
    kill(bridge, SIGTERM);
    waitpid(bridge, NULL, 0);
    if (WIFEXITED(status) && WEXITSTATUS(status) == EXIT_SUCCESS) {
        puts("DEMO_OK");
        return EXIT_SUCCESS;
    }
    if (WIFEXITED(status) && WEXITSTATUS(status) == EXIT_DEGRADED) {
        puts("DEMO_DEGRADED");
        return EXIT_SUCCESS;
    }
    puts("DEMO_HANG");
    return EXIT_FAILURE;
}
