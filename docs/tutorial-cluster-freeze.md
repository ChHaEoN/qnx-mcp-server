# Tutorial: why did the whole instrument cluster freeze?

In this tutorial you reproduce a freeze on your own QNX 8.0 QEMU guest, then
diagnose it with an AI assistant that can only read. The tools come from
RuntimeLens, whose repository and server are named `qnx-mcp-server`.

A simulated front radar stops delivering frames. The radar only feeds the
driver-assistance (ADAS) line of the cluster, yet the speedometer freezes too,
while the vehicle-state service keeps logging heartbeats. You will find out why
from thread states, logs and source, then check the repaired behaviour.

Everything here is a development simulation written for this project. It makes
no safety claim.

You will:

1. build and stage five small C programs;
2. run them healthy, then with the fault;
3. connect an MCP client with per-call approval;
4. diagnose the freeze with four read-only tools;
5. separate what was observed from what was inferred or not visible;
6. review the fix, rerun it yourself and clean up.

Blocks marked **Your output** are for you to run and paste your own result.
Real-target captures are not stored in this repository.

## 1. Before you start

Obtain these yourself, under their own licences. This repository ships none of
them.

- A QNX SDP 8.0 installation on Linux or WSL2, with `qcc`.
- A QNX 8.0 QEMU guest built from it, with SSH and SFTP, and a non-root account.
  Follow [the x86_64 setup](qemu.md) or [the aarch64 setup](qemu-aarch64.md).
- Python 3.12 and [uv](https://docs.astral.sh/uv/getting-started/installation/).
- An MCP client that can ask before every tool call. See
  [client setup](clients.md).

The commands below use the variables and files from the x86_64 setup: `$work` is
your private lab directory outside the repository, `$work/ssh.conf` defines the
host `qnx-mcp-demo`, and `$work/qemu.local.yaml` is your server profile. The
guest account is `qnxuser`; use the paths your image really has.

Install the server inside Linux:

```sh
repo=/absolute/path/to/qnx-mcp-server
cd "$repo"
uv sync --locked
```

## 2. Meet the sample

The sources are in [examples/cluster_freeze](../examples/cluster_freeze/README.md).

```text
cluster_display ── GET_PANEL / GET_TELLTALES ──> vehicle_fusion ── GET_OBJECTS ──> radar_svc
  tid 1  main, joins the panel thread            tid 1  request worker            tid 1  request loop
  tid 2  panel thread                            tid 2  radar sync                tid 2  front end
  tid 3  telltale thread                         tid 3  heartbeat
diag_svc: two idle receiver threads, unrelated   cockpit_launch: starts and stops the others
```

Each arrow is a synchronous QNX message: the sender stays blocked until the
receiver replies. `cockpit_launch` has three modes.

| Command | Radar | Fusion service |
| --- | --- | --- |
| `./cockpit_launch --healthy` | Keeps running | Holds a lock while it asks the radar, with no deadline |
| `./cockpit_launch` | Front end is lost | Same code as healthy |
| `./cockpit_launch --fixed` | Front end is lost | Releases the lock first and bounds the wait |

## 3. Build and stage

Load your SDK environment in this shell, then build:

```sh
mkdir -p "$work/cluster-build"
for p in radar_svc vehicle_fusion cluster_display diag_svc cockpit_launch; do
  qcc -Vgcc_ntox86_64 -Wall -Wextra -Werror -O0 -g -DWATCHDOG_SECONDS=900 \
    -o "$work/cluster-build/$p" "$repo/examples/cluster_freeze/$p.c" -lslog2
done
```

For an aarch64 guest, use `-Vgcc_ntoaarch64le`.

Every program has a watchdog so that a frozen run ends by itself.
`-DWATCHDOG_SECONDS=900` raises it to its upper limit, which leaves you room to
approve each tool call. Without the flag the freeze ends much sooner.

Copy the binaries and the sources into a directory under the profile's read
root. A snapshot guest forgets them on exit, so repeat this after every boot.

```sh
dest=/data/home/qnxuser/qnx-mcp-demo/cluster
ssh -F "$work/ssh.conf" qnx-mcp-demo "mkdir -p $dest"
sftp -F "$work/ssh.conf" -b - qnx-mcp-demo <<EOF
put $work/cluster-build/* $dest/
put $repo/examples/cluster_freeze/*.c $dest/
put $repo/examples/cluster_freeze/cockpit.h $dest/
EOF
ssh -F "$work/ssh.conf" qnx-mcp-demo \
  "cd $dest && chmod 755 radar_svc vehicle_fusion cluster_display diag_svc cockpit_launch"
```

Run the launcher from that directory: it starts the other programs by relative
path.

## 4. Healthy run

```sh
ssh -F "$work/ssh.conf" qnx-mcp-demo \
  'cd /data/home/qnxuser/qnx-mcp-demo/cluster && ./cockpit_launch --healthy >healthy-run.txt
   result=$?
   cat healthy-run.txt
   exit "$result"'
```

The launcher prints a `COCKPIT_READY` line with the process and channel IDs, then
the panels. A panel looks like this:

```text
+------------------ CLUSTER frame  3 ------------------+
|  SPEED  51 km/h   GEAR D   ADAS FCW ready, 2 objects |
+------------------------------------------------------+
```

A healthy run renders all twelve frames and ends with a `DEMO_OK` line. The bug
is already in the code, but it stays hidden while the radar answers.

**Your output** (run and paste your own):

```text
<COCKPIT_READY line, last panel and DEMO_OK line>
```

## 5. Fault run

In a second terminal, the **operator terminal**, start the fault mode and leave
it running:

```sh
ssh -F "$work/ssh.conf" qnx-mcp-demo \
  'cd /data/home/qnxuser/qnx-mcp-demo/cluster && ./cockpit_launch'
```

The panels stop part-way. In the recorded x86_64 run the panel froze at frame 3;
yours may stop at a different frame. Nothing crashes. When the watchdog finally
expires, the launcher prints a `DEMO_HANG` line.

**Your output** (run and paste your own):

```text
<COCKPIT_READY line and the last panel before the freeze>
```

Note the PIDs and channel IDs in `COCKPIT_READY`. You can check the assistant's
evidence against them.

## 6. Connect the MCP client

Add the server to your client as [client setup](clients.md) describes. The
command it runs inside Linux is:

```sh
/bin/sh /absolute/path/to/qnx-mcp-server/scripts/launch-mcp.sh --profile /absolute/private/qemu.local.yaml
```

Keep the profile and its key outside the repository, with `read_roots` limited to
the demo directory.

Before the first request, make the client ask before every call. In Claude
Desktop that is the **Manual** permission mode; VS Code needs the workspace
policy from the client setup. The tools' read-only annotations do not make the
client ask.

Check that exactly these four tools appear:

| Tool | What it reads |
| --- | --- |
| `system_info` | Release, architecture, CPUs, approximate memory, available capabilities |
| `list_processes` | Processes, threads, states, blocking peers and a wait analysis |
| `read_system_log` | A bounded, filtered snapshot of the system log |
| `read_file` | A bounded page of a file, or a directory listing, under an approved root |

None of them starts, stops or changes anything on the target.

## 7. Diagnose the freeze

While the fault run is frozen, open a fresh chat without attaching any source,
and ask:

> The instrument cluster stopped updating: `cluster_display` repeats its last
> frame while `vehicle_fusion` keeps logging heartbeats. Diagnose it using only
> the QNX MCP tools. The sources `cluster_display.c`, `radar_svc.c`,
> `vehicle_fusion.c` and `cockpit.h` are staged in
> `/data/home/qnxuser/qnx-mcp-demo/cluster`. The programs log to the slog2
> buffer sets `qnx_mcp_cluster_display`, `qnx_mcp_cluster_fusion`,
> `qnx_mcp_cluster_radar` and `qnx_mcp_cluster_heartbeat`. Separate observed
> thread states from inferences and cite the source statements.

Approve each call after reading its arguments. An assistant chooses its own
order and wording, so your chat will differ. The steps below show what each tool
can contribute, and you can ask for any call it skips.

### 7.1 Identify the target: `system_info`

```json
{}
```

Confirm that this is the guest you meant, with SFTP available.

**Your output** (run and paste your own):

```json
<system_info result>
```

### 7.2 Follow the waits: `list_processes`

```json
{"name": "cluster_display"}
```

The result holds the display's threads and a `wait_analysis` that follows their
waits into other processes. The recorded states during the freeze were:

| Thread | State | Meaning |
| --- | --- | --- |
| `cluster_display` 1 | `JOIN` on thread 2 | Waits for the panel thread |
| `cluster_display` 2 and 3 | `REPLY` and `SEND` to `vehicle_fusion` | One request accepted, one not yet received |
| `vehicle_fusion` 1 | `MUTEX?` with a sync ID | Waits for a mutex; no owner is named |
| `vehicle_fusion` 2 | `REPLY` to `radar_svc` | The radar accepted a request and has not replied |
| `vehicle_fusion` 3 | `NANOSLEEP` | The heartbeat, which wakes by itself |
| `radar_svc` 1 | `RECEIVE` on a private channel | Waits for a frame event, not for requests |
| `radar_svc` 2 | `CONDVAR` | The front end waits to be re-initialised |
| `diag_svc` 1 and 2 | `RECEIVE` | An idle server, unrelated |

To see rows outside the display's own, call `list_processes` again with another
`name`.

**Your output** (run and paste your own):

```json
<list_processes result, including wait_analysis>
```

### 7.3 Read `wait_analysis`

| Field | What it holds |
| --- | --- |
| `edges` | One entry per blocked thread: its target process and the threads that could release it |
| `candidate_basis` | `observed`, `inferred` or `possible` |
| `ends` | Where the chains stop, ranked: `untimed_wait`, `unresolved`, `not_visible`, `self_resolving` |
| `cycles` | Groups of threads that wait on each other |
| `limitations` | What this snapshot cannot tell |

In the recorded freeze, the radar's `RECEIVE` and `CONDVAR` threads ranked first,
the heartbeat's `NANOSLEEP` thread ranked last, and there were no cycles. This is
a chain with a stuck end, not a deadlock cycle.

Read the basis before you believe a link:

- **Observed:** each thread's state, and for `SEND` and `REPLY` the peer
  *process* and channel. The `JOIN` target thread is observed too.
- **Inferred or possible:** which *thread* in the peer process will release a
  wait. `pidin`, which the tool parses, does not name it. When that process has
  exactly one other thread the analysis says `inferred`; otherwise it lists every
  candidate as `possible`. In the recorded run, all candidate threads except the
  `JOIN` target were `possible`.
- **Not visible:** who owns the mutex. Processes that the SSH account cannot see
  cannot be followed either, and one snapshot says nothing about history.

A thread in `RECEIVE` is often just an idle server, as in `diag_svc`. The radar's
`RECEIVE` matters because the request chain leads to it and it waits on a
different channel from the one that takes requests.

### 7.4 Correlate the requests: `read_system_log`

```json
{"buffer_set": "qnx_mcp_cluster_fusion"}
```

```json
{"buffer_set": "qnx_mcp_cluster_radar"}
```

```json
{"buffer_set": "qnx_mcp_cluster_radar", "severity_max": 3}
```

The programs write these markers, where `N` is a request ID:

| Source | Marker |
| --- | --- |
| Fusion, radar sync thread | `radar object request N sent while holding state_lock` |
| Fusion, request worker | `panel request N received; waiting for state_lock` or the `telltale` form |
| Radar, request loop | `object request N accepted; waiting for the next radar frame on channel C` |
| Radar, front end (warning) | `radar front end lost after frame F; waiting for re-initialisation` |

Look for the last radar request ID that was sent but has no `answered` marker.
Each log entry carries a thread ID. That is how you learn **which** fusion thread
sent while holding `state_lock` and which one then waited for it. The mutex owner
comes from these logs and the source, not from `pidin`.

Heartbeats go to their own buffer set, `qnx_mcp_cluster_heartbeat`, so they do not
push the markers out of a bounded read. They show that the process is alive, not
that requests make progress.

**Your output** (run and paste your own):

```json
<fusion and radar log entries around the last request>
```

### 7.5 Confirm in the source: `read_file`

```json
{"path": "/data/home/qnxuser/qnx-mcp-demo/cluster/vehicle_fusion.c", "line_numbers": true}
```

Follow `next_offset` until you reach `sync_radar_holding_lock`:

```c
static void sync_radar_holding_lock(uint32_t id)
{
    struct cockpit_msg reply;
    pthread_mutex_lock(&state_lock);
    note(20, "radar object request %u sent while holding state_lock", id);
    if (request_objects(id, &reply, NULL) == -1) fail("radar MsgSend");
    adas = reply.adas;
    objects = reply.objects;
    pthread_mutex_unlock(&state_lock);
    note(21, "radar object request %u answered", id);
}
```

`request_objects` calls `MsgSend`, and the `NULL` argument means no deadline.
Then read `radar_svc.c`: it accepts the request and defers `MsgReply` until the
next frame event.

### 7.6 The explanation

Put together:

1. The radar front end stops, so the frame event never comes (log and source).
2. The radar service holds its reply, waiting for that event (state and source).
3. The fusion sync thread stays `REPLY`-blocked on the radar (observed).
4. It does so while holding `state_lock` (log and source; not visible to `pidin`).
5. The fusion request worker waits for that lock (state, log and source).
6. The display's two requests wait on fusion, so the whole panel stops,
   speed included (observed).

Compare the assistant's answer with this list. Ask it to mark any claim that has
no observation behind it, and check its line references against the file.

## 8. Fix it yourself and rerun

The defect has two parts: the lock is held across a message pass, and the pass
has no deadline. A fix should remove both. The sample keeps the repaired path
next to the faulty one. This is `request_objects`, which arms a kernel timeout on
the `SEND` and `REPLY` states immediately before `MsgSend`:

```c
static int request_objects(uint32_t id, struct cockpit_msg *reply, const uint64_t *deadline_ns)
{
    struct cockpit_msg request = {.type = GET_OBJECTS, .request_id = id};
    if (deadline_ns != NULL &&
        TimerTimeout(CLOCK_MONOTONIC, _NTO_TIMEOUT_SEND | _NTO_TIMEOUT_REPLY, NULL,
                     deadline_ns, NULL) == -1)
        fail("TimerTimeout");
    return MsgSend(radar_coid, &request, sizeof(request), reply, sizeof(*reply));
}
```

And this is the core of `sync_radar_with_deadline`, trimmed from the source. The
call happens **without** `state_lock`; the lock is taken only to publish the
result, and a timeout marks ADAS unavailable:

```c
    int rc = request_objects(id, &reply, &deadline_ns);
    int saved = errno;
    if (rc == -1 && saved != ETIMEDOUT) {
        errno = saved;
        fail("radar MsgSend");
    }
    pthread_mutex_lock(&state_lock);
    adas = rc == -1 ? ADAS_UNAVAILABLE : reply.adas;
    objects = rc == -1 ? 0 : reply.objects;
    pthread_mutex_unlock(&state_lock);
```

Compare this with the fix your assistant proposed. The assistant cannot apply
it: you review the code, build and run.

End the frozen run first (see cleanup), or wait for its watchdog. Then run the
repaired path with the radar still failing:

```sh
ssh -F "$work/ssh.conf" qnx-mcp-demo \
  'cd /data/home/qnxuser/qnx-mcp-demo/cluster || exit 1
   ./cockpit_launch --fixed >fixed-run.txt
   result=$?
   tail -4 fixed-run.txt
   exit "$result"'
```

Expect `ADAS FCW UNAVAILABLE` in the later panels, all twelve frames and a final
`DEMO_OK` line. The speedometer keeps updating. Ask the assistant to confirm it
with reads:

```json
{"path": "/data/home/qnxuser/qnx-mcp-demo/cluster/fixed-run.txt"}
```

```json
{"buffer_set": "qnx_mcp_cluster_fusion", "severity_max": 3}
```

**Your output** (run and paste your own):

```text
<last panel and DEMO_OK line>
```

The radar is still broken: this change contains the failure, it does not repair
the radar. A timeout also does not cancel the radar's pending request. If a late
reply finds the requester gone, `radar_svc` logs a warning; this sample never
exercises that path.

## 9. Clean up

If a faulty run is still frozen, end the display from the operator side. The
launcher then stops the other services:

```sh
ssh -F "$work/ssh.conf" qnx-mcp-demo 'slay cluster_display'
```

Check that no sample process is left:

```json
{"name": "cluster_display"}
```

Repeat with `vehicle_fusion`, `radar_svc` and `diag_svc`. Then remove the staged
files, shut the guest down and remove the server entry from your client if you
added it only for this tutorial:

```sh
ssh -F "$work/ssh.conf" qnx-mcp-demo 'rm -r /data/home/qnxuser/qnx-mcp-demo/cluster'
rm -r "$work/cluster-build"
```

The server's audit log stays on your host. Review it, keep it private, and delete
it when you no longer need it.

## Troubleshooting

| Symptom | Check |
| --- | --- |
| `path_denied` from `read_file` | The path is outside `read_roots`, or is a symlink |
| `list_processes` returns no sample process | The watchdog ended the run, or the server's SSH account differs from the one that started it |
| Status is `partial` | Read `warnings`: some evidence was unavailable or clipped |
| The client runs a tool without asking | Set the permission mode or policy again for this chat |
| Host key rejected after a reboot | Verify the new key from the console, as in the guest setup |

## What was checked

[Manual verification](manual-testing.md) records the sample's fault, `--healthy`
and `--fixed` runs on x86_64 and aarch64 QEMU guests, and the four tools through
a stdio MCP client. This tutorial's commands have not yet been run end to end as
written, and no run of this sample in a graphical MCP client is recorded.
