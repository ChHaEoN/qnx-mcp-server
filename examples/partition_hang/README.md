# Cross-partition request hang

A simulated cockpit for development only, written for this project. It makes no
safety claim. A QNX cluster service asks for the navigation speed limit, which
the infotainment partition owns. The request crosses a local QNX bridge and a
TCP link. In fault mode the infotainment responder accepts and logs requests
after the first two but never answers them. Both sides keep logging heartbeats,
yet the cluster service makes no progress.

```text
QNX partition                                                 infotainment partition
cluster_svc ── MsgSend GET_SPEED_LIMIT ──> ivi_bridge ── TCP "REQ id" ──> ivi_responder
  tid 1  request loop, no deadline           tid 1  receive, forward,        tid 1  answers, or
  tid 2  heartbeat                                  defer MsgReply                  withholds (fault)
partition_launch: starts the bridge and the service, reports the result      tid 2  heartbeat
```

**The bug.** `cluster_svc` calls `MsgSend` with no deadline. The bridge receives
the request, forwards it with its request ID and defers `MsgReply` until a
response line arrives. When the responder withholds its answer, the bridge's
`read` never returns, and the cluster service stays REPLY-blocked for as long as
the other partition is silent.

`pidin` sees only the QNX side. On the tested local QEMU guest, with the
responder on the same guest for the local check, the fault showed:

| Thread | `pidin` state and Blocked field | Meaning |
| --- | --- | --- |
| `cluster_svc` 1 | `REPLY` to `ivi_bridge`'s PID | Request accepted by the bridge, no reply yet. |
| `cluster_svc` 2 | `NANOSLEEP` | Heartbeat; it wakes by itself. |
| `ivi_bridge` 1 | `REPLY` to `io-sock`'s PID | Waiting in `read` on the TCP socket. |

`pidin` cannot show the responder in another partition. The link from the
bridge to it is **inferred** from the bridge's log (`request 703 forwarded ...;
reply deferred` with no `answered` line) and, where the responder's log is
readable, corroborated by `request 703 received; response withheld`.

**The fix** (`--fixed`): `TimerTimeout(CLOCK_MONOTONIC, _NTO_TIMEOUT_SEND |
_NTO_TIMEOUT_REPLY, ...)` bounds each request to 2 s. On `ETIMEDOUT` the service
marks the limit unavailable, keeps showing the last value as stale and goes on.
The bridge's channel does not set `_NTO_CHF_UNBLOCK`, so the kernel unblocks the
caller at once. A response that arrives later fails `MsgReply` with `ESRCH`; the
bridge logs it as discarded. The timeout does not cancel the request on the
responder's side.

| Command | Responder | Result |
| --- | --- | --- |
| `./partition_launch ADDR PORT` | fault mode | Two answers, then the service hangs; `DEMO_HANG` after its watchdog. |
| `./partition_launch ADDR PORT --fixed` | fault mode | Two answers, then timeouts and a stale limit; `DEMO_DEGRADED`. |
| `./partition_launch ADDR PORT` | `--healthy` | Six answers; `DEMO_OK`. |
| `./partition_launch ADDR PORT --fixed` | `--late` | Two answers, then each answer arrives 3 s late; the service times out and shows a stale limit, and the bridge logs each late response as discarded; `DEMO_DEGRADED`. |

Start the responder first, in the other partition (or, for a local check, on the
same guest): `./ivi_responder BIND_ADDR PORT [--healthy | --late]`. It accepts
one connection per run and ends by its own watchdog.

## Build and stage

Compile the QNX side from Linux with the SDK environment loaded, and keep the
binaries in your private lab:

```sh
repo=/absolute/path/to/qnx-mcp-server
mkdir -p "$work/partition-build"
for p in ivi_bridge cluster_svc partition_launch ivi_responder; do
  qcc -Vgcc_ntox86_64 -Wall -Wextra -O0 -g \
    -o "$work/partition-build/$p" "$repo/examples/partition_hang/$p.c" -lslog2 -lsocket
done
```

For an aarch64 guest use `-Vgcc_ntoaarch64le`. `ivi_responder.c` is plain
POSIX C: on a Linux partition, build it with `gcc -pthread`. Add
`-DWATCHDOG_SECONDS=N` (1 to 900, default 30) to change the watchdog.

Stage the binaries and these sources under the profile's read root, so the
assistant can read the source it diagnoses.

## Diagnose with the four tools

With the fault running, ask the assistant why the cluster's speed limit stopped
updating, using only the QNX tools. A complete answer:

- `list_processes` shows `cluster_svc` REPLY-blocked on `ivi_bridge`, and the
  bridge REPLY-blocked on `io-sock`, while the heartbeat thread runs.
- `read_system_log` on `qnx_mcp_partition_bridge` shows the last request
  forwarded with no `answered` line; `qnx_mcp_partition_heartbeat` shows the
  service is alive.
- `read_file` on `cluster_svc.c` shows the `MsgSend` with no deadline, and on
  `ivi_bridge.c` the deferred reply.
- It proposes bounding the call with `TimerTimeout` and handling `ETIMEDOUT`,
  as `--fixed` does, and labels the remote link inferred.

The developer reviews the fix, rebuilds, restages and reruns by hand. The
server only reads.

## Status

Checked on the local x86_64 QEMU guest with the responder on the same guest:
the four rows of the table above, and the `pidin` states shown. In the `--late`
run, the bridge logged `late response for request N discarded; caller already
gone` for requests 703 to 705; request 706 was still pending when the service
finished.

Also checked across two local virtual machines: the QNX side on the x86_64
QEMU guest, and the responder built with `gcc -static` in an aarch64 Linux
guest under QEMU. The fault, `--fixed` and healthy runs gave `DEMO_HANG`,
`DEMO_DEGRADED` and `DEMO_OK`, the responder logged the withheld request, and
the four tools passed on the QNX side during the fault. `list_processes`
reports the bridge's wait as `not_visible`, because `io-sock` belongs to
another user.

Also run under QNX Hypervisor 8.0.5 on an AWS Graviton bare-metal instance,
with two guests on the host's bridge: the QNX side in a QNX 8.0 guest, the
responder in an aarch64 Linux guest. The server reached the QNX guest through
the host on a fixed SSH jump route, using a named target set
([docs/target-sets.md](../../docs/target-sets.md)). The fault, `--fixed` and
healthy runs gave `DEMO_HANG`, `DEMO_DEGRADED` and `DEMO_OK`; during the fault
the four tools passed on the guest, `pidin` showed the states in the table
above, and the Linux responder logged the withheld request. The late-response
path was exercised only on the local QEMU guest, not under the hypervisor.
