/* Original QNX bridge: forwards each local IPC request to the infotainment
 * partition over TCP and defers MsgReply until that partition answers. */
#include "partition.h"

#include <arpa/inet.h>
#include <netinet/in.h>
#include <sys/socket.h>

static int connect_responder(const char *address, int port)
{
    struct sockaddr_in peer = {.sin_family = AF_INET, .sin_port = htons((uint16_t)port)};
    if (port < 1 || port > 65535 || inet_pton(AF_INET, address, &peer.sin_addr) != 1) {
        fprintf(stderr, "expected an IPv4 address and a port\n");
        exit(EXIT_FAILURE);
    }
    int fd = socket(AF_INET, SOCK_STREAM, 0);
    if (fd == -1) fail("socket");
    if (connect(fd, (struct sockaddr *)&peer, sizeof(peer)) == -1) fail("connect to responder");
    return fd;
}

static void send_line(int fd, const char *line)
{
    size_t left = strlen(line);
    while (left != 0) {
        ssize_t n = write(fd, line, left);
        if (n == -1 && errno == EINTR) continue;
        if (n <= 0) fail("write to responder");
        line += n;
        left -= (size_t)n;
    }
}

/* Reads one response line; blocks for as long as the responder stays silent. */
static int read_line(int fd, char *buffer, size_t size)
{
    size_t used = 0;
    while (used + 1 < size) {
        ssize_t n = read(fd, buffer + used, 1);
        if (n == -1 && errno == EINTR) continue;
        if (n <= 0) return -1;
        if (buffer[used] == '\n') break;
        ++used;
    }
    buffer[used] = '\0';
    return 0;
}

int main(int argc, char **argv)
{
    if (argc != 4) {
        fprintf(stderr, "usage: ivi_bridge READY_FD RESPONDER_IPV4 PORT\n");
        return EXIT_FAILURE;
    }
    alarm(BRIDGE_WATCHDOG_SECONDS);
    log_init("qnx_mcp_partition_bridge");
    int ready_fd = number(argv[1]);
    int tcp = connect_responder(argv[2], number(argv[3]));
    note(10, "connected to the infotainment responder");

    int chid = ChannelCreate(0);
    if (chid == -1) fail("bridge ChannelCreate");
    if (write(ready_fd, &chid, sizeof(chid)) != (ssize_t)sizeof(chid)) fail("report ready");
    close(ready_fd);

    for (;;) {
        struct limit_msg msg;
        int rcvid = MsgReceive(chid, &msg, sizeof(msg), NULL);
        if (rcvid == -1) fail("bridge MsgReceive");
        if (rcvid == 0) continue;
        if (msg.type != GET_SPEED_LIMIT) {
            MsgError(rcvid, EINVAL);
            continue;
        }
        char line[64];
        snprintf(line, sizeof(line), "REQ %u\n", msg.request_id);
        send_line(tcp, line);
        note(11, "request %u forwarded to the infotainment partition; reply deferred",
             msg.request_id);
        unsigned id;
        int limit;
        if (read_line(tcp, line, sizeof(line)) == -1) fail("responder connection closed");
        if (sscanf(line, "RSP %u %d", &id, &limit) != 2 || id != msg.request_id) {
            warn_note(13, "unexpected response line for request %u", msg.request_id);
            MsgError(rcvid, EIO);
            continue;
        }
        msg.speed_limit_kph = limit;
        if (MsgReply(rcvid, 0, &msg, sizeof(msg)) == -1) {
            /* The caller gave up (for example its deadline expired): a late answer is dropped. */
            if (errno != ESRCH) fail("bridge MsgReply");
            warn_note(14, "late response for request %u discarded; caller already gone", id);
            continue;
        }
        note(12, "request %u answered: limit %d", id, limit);
    }
}
