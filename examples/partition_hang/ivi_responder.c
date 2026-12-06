/* Original infotainment responder, portable POSIX C (QNX or Linux). It answers
 * speed-limit requests; in fault mode it logs requests after the first two but
 * never answers them, while its heartbeat keeps logging. In late mode it answers
 * requests after the first two only after LATE_SECONDS, past the caller's
 * deadline, to exercise the bridge's late-response path. */
#include <arpa/inet.h>
#include <errno.h>
#include <netinet/in.h>
#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <time.h>
#include <unistd.h>

#ifndef WATCHDOG_SECONDS
#define WATCHDOG_SECONDS 30
#endif

/* Longer than the 2 s deadline cluster_svc sets with --fixed. */
#define LATE_SECONDS 3

static void fail(const char *operation)
{
    perror(operation);
    exit(EXIT_FAILURE);
}

static void say(const char *format, unsigned value)
{
    fprintf(stderr, "ivi_responder: ");
    fprintf(stderr, format, value);
    fputc('\n', stderr);
}

static void *heartbeat(void *unused)
{
    (void)unused;
    for (unsigned n = 1;; ++n) {
        say("heartbeat %u: ivi_responder alive", n);
        struct timespec t = {1, 0};
        nanosleep(&t, NULL);
    }
    return NULL;
}

int main(int argc, char **argv)
{
    int healthy = argc == 4 && strcmp(argv[3], "--healthy") == 0;
    int late = argc == 4 && strcmp(argv[3], "--late") == 0;
    if (argc != 3 && !healthy && !late) {
        fprintf(stderr, "usage: ivi_responder BIND_IPV4 PORT [--healthy | --late]\n");
        return EXIT_FAILURE;
    }
    alarm(WATCHDOG_SECONDS + 10);
    struct sockaddr_in local = {.sin_family = AF_INET};
    long port = strtol(argv[2], NULL, 10);
    if (port < 1 || port > 65535 || inet_pton(AF_INET, argv[1], &local.sin_addr) != 1) {
        fprintf(stderr, "expected an IPv4 address and a port\n");
        return EXIT_FAILURE;
    }
    local.sin_port = htons((unsigned short)port);
    int listener = socket(AF_INET, SOCK_STREAM, 0);
    int on = 1;
    if (listener == -1) fail("socket");
    setsockopt(listener, SOL_SOCKET, SO_REUSEADDR, &on, sizeof(on));
    if (bind(listener, (struct sockaddr *)&local, sizeof(local)) == -1) fail("bind");
    if (listen(listener, 1) == -1) fail("listen");
    pthread_t beat;
    if (pthread_create(&beat, NULL, heartbeat, NULL) != 0) fail("pthread_create");

    int peer = accept(listener, NULL, NULL);
    if (peer == -1) fail("accept");
    FILE *in = fdopen(peer, "r");
    if (in == NULL) fail("fdopen");
    char line[64];
    for (unsigned answered = 0; fgets(line, sizeof(line), in) != NULL;) {
        unsigned id;
        if (sscanf(line, "REQ %u", &id) != 1) continue;
        if (late && answered >= 2) {
            say("request %u received; answering late", id);
            struct timespec t = {LATE_SECONDS, 0};
            nanosleep(&t, NULL);
        } else if (!healthy && answered >= 2) {
            say("request %u received; response withheld (fault mode)", id);
            continue;
        }
        char reply[64];
        int n = snprintf(reply, sizeof(reply), "RSP %u %d\n", id, 80);
        if (write(peer, reply, (size_t)n) != n) fail("write");
        ++answered;
        say("request %u answered", id);
    }
    return EXIT_SUCCESS;
}
