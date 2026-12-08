# Codelab: why did the whole instrument cluster freeze?

In this codelab you reproduce a freeze on your own QNX 8.0 guest in QEMU, then
diagnose it with an AI assistant that uses RuntimeLens. RuntimeLens is an MCP
server that gives the assistant a fixed set of read-only tools over SSH; its
repository and Python package are named `qnx-mcp-server`, and its command is
`qnx-mcp`.

A simulated front radar stops delivering frames. The radar only feeds the
driver-assistance (ADAS) line of the cluster, yet the speedometer freezes too,
while the vehicle-state service keeps logging heartbeats. You will find out why
from thread states, logs and source, then check the repaired behaviour.

Everything here is a development simulation written for this project. It makes
no safety claim.

You will:

1. boot a QNX guest and connect RuntimeLens to it;
2. build and stage five small C programs;
3. run them healthy, then with the fault;
4. diagnose the freeze with an MCP client that asks before every call;
5. separate what was observed from what was inferred or not visible;
6. review the fix, rerun it and clean up;
7. optionally, on a lab guest only, let the assistant end the frozen run and
   start the repaired one.

Each step ends with a **Checkpoint**: what you should see before you go on.
Blocks marked **Your output** are for your own result; real-target captures are
not stored in this repository.

## What you need

| Item | Used here |
| --- | --- |
| QNX version | QNX SDP 8.0 for Linux (validated with the 8.0.5 components), with your own licence |
| Target | QNX 8.0 guest on **x86_64 QEMU**; an **aarch64 QEMU `virt`** guest works the same way |
| Toolchain | `qcc` from the SDP, variant `-Vgcc_ntox86_64` (or `-Vgcc_ntoaarch64le`) |
| Host | Linux, or WSL2 on Windows (validated on Ubuntu 24.04) |
| Server | Python 3.12 and [uv](https://docs.astral.sh/uv/getting-started/installation/) |
| Client | An MCP client that can ask before every tool call: Claude Desktop or VS Code, see [client setup](clients.md) |

This repository ships no QNX software, image or SDK file. Get the SDP through
[QNX Everywhere](https://www.qnx.com/products/everywhere/). The QNX reference for
everything used below is on [qnx.com](https://www.qnx.com/developers/docs/8.0/):
[`MsgSend()`](https://www.qnx.com/developers/docs/8.0/com.qnx.doc.neutrino.lib_ref/topic/m/msgsend.html),
[`TimerTimeout()`](https://www.qnx.com/developers/docs/8.0/com.qnx.doc.neutrino.lib_ref/topic/t/timertimeout.html),
[`pidin`](https://www.qnx.com/developers/docs/8.0/com.qnx.doc.neutrino.utilities/topic/p/pidin.html),
[`slog2info`](https://www.qnx.com/developers/docs/8.0/com.qnx.doc.neutrino.utilities/topic/s/slog2info.html)
and [`qcc`](https://www.qnx.com/developers/docs/8.0/com.qnx.doc.neutrino.utilities/topic/q/qcc.html).

## 1. Boot the guest

Follow [the x86_64 setup](qemu.md) (or [the aarch64 setup](qemu-aarch64.md)) to
the end. It builds an image with `mkqnximage`, boots it with a loopback-only SSH
forward, installs a dedicated key for the non-root account `qnxuser`, verifies
the guest's host key from its serial console, and writes two private files:

- `$work/ssh.conf`, which defines the SSH host `qnx-mcp-demo` for your own
  operator commands;
- `$work/keys/`, with the client key and the verified `known_hosts`.

`$work` is your private lab directory outside the repository. Every later
command assumes it is set in your shell. The paths below use the account
`qnxuser` and its home `/data/home/qnxuser`, as on the validated image; use the
values your image really has.

**Checkpoint.**

```sh
ssh -F "$work/ssh.conf" qnx-mcp-demo 'uname -s; id -u; mkdir -p /data/home/qnxuser/qnx-mcp-demo'
```

prints `QNX`, then a non-zero user ID. If SSH refuses the host key, verify the
new key from the console as the setup describes; never accept it blindly.

## 2. Install RuntimeLens and write its profile

Inside Linux, clone the repository and install it:

```sh
repo=/absolute/path/to/qnx-mcp-server
cd "$repo"
uv sync --locked
```

The server reads one **profile**: which target it may reach, as which account,
with which keys, and under which directories `read_file` may read. Copy
[targets/qemu.yaml](../targets/qemu.yaml) to `$work/qemu.local.yaml` and set the
key paths. Relative paths are resolved against the profile's own directory:

```yaml
target_id: qemu
host: 127.0.0.1
port: 22222
user: qnxuser
key_path: keys/client_ed25519
known_hosts: keys/known_hosts
arch: x86_64
read_roots:
  - /data/home/qnxuser/qnx-mcp-demo
```

For the aarch64 guest, start from
[targets/qemu-aarch64.yaml](../targets/qemu-aarch64.yaml) instead.

Keep `read_roots` this narrow: the assistant can read the demo directory and
nothing else. The profile refuses `/`, `/dev` and `/proc` as roots.

**Checkpoint.**

```sh
/bin/sh "$repo/scripts/launch-mcp.sh" --version
```

prints the server version. This is the same launcher your MCP client will run.

## 3. Meet the sample

The sources are in [examples/cluster_freeze](../examples/cluster_freeze/README.md).

```text
cluster_display ── GET_PANEL / GET_TELLTALES ──> vehicle_fusion ── GET_OBJECTS ──> radar_svc
  tid 1  main, joins the panel thread            tid 1  request worker            tid 1  request loop
  tid 2  panel thread                            tid 2  radar sync                tid 2  front end
  tid 3  telltale thread                         tid 3  heartbeat
diag_svc: two idle receiver threads, unrelated   cockpit_launch: starts and stops the others
```

Each arrow is a synchronous QNX message: the sender stays blocked until the
receiver replies. `cockpit_launch` has three modes:

| Command | Radar | Fusion service |
| --- | --- | --- |
| `./cockpit_launch --healthy` | Keeps running | Holds a lock while it asks the radar, with no deadline |
| `./cockpit_launch` | Front end is lost | Same code as healthy |
| `./cockpit_launch --fixed` | Front end is lost | Releases the lock first and waits at most 2 s |

Every program logs to its own slog2 buffer set, and each marker has a numeric
code you can filter on:

| Buffer set | Code | Marker (`N` is a request ID) |
| --- | --- | --- |
| `qnx_mcp_cluster_display` | 10, 11 | `panel request N sent to vehicle_fusion`, `... answered; frame F rendered` |
| `qnx_mcp_cluster_fusion` | 20 | `radar object request N sent while holding state_lock` |
| `qnx_mcp_cluster_fusion` | 21 | `radar object request N answered` |
| `qnx_mcp_cluster_fusion` | 22, 23 | Fixed mode: `sent with a 2 s deadline`, and the warning `timed out; ADAS marked unavailable` |
| `qnx_mcp_cluster_fusion` | 40, 41 | `panel request N received; waiting for state_lock` (or `telltale`), `... answered` |
| `qnx_mcp_cluster_radar` | 30, 31 | `object request N accepted; waiting for the next radar frame on channel C`, `... answered from radar frame F` |
| `qnx_mcp_cluster_radar` | 35 | Warning: `radar front end lost after frame F; waiting for re-initialisation` |
| `qnx_mcp_cluster_heartbeat` | 50 | `heartbeat N: vehicle_fusion alive` |

Warnings are logged at slog2 severity 3, so a `severity_max` of 3 returns only
them.

## 4. Build and stage

Load the SDP environment in this shell, then build with `qcc`:

```sh
. /absolute/path/to/qnx800/qnxsdp-env.sh
mkdir -p "$work/cluster-build"
for p in radar_svc vehicle_fusion cluster_display diag_svc cockpit_launch; do
  qcc -Vgcc_ntox86_64 -Wall -Wextra -Werror -O0 -g -DWATCHDOG_SECONDS=900 \
    -o "$work/cluster-build/$p" "$repo/examples/cluster_freeze/$p.c" -lslog2
done
```

For an aarch64 guest, use `-Vgcc_ntoaarch64le`.

Every program has a watchdog so that a frozen run ends by itself.
`-DWATCHDOG_SECONDS=900` raises it to its upper limit, which leaves you room to
read and approve each tool call. Without the flag the freeze ends much sooner.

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

**Checkpoint.** `ssh -F "$work/ssh.conf" qnx-mcp-demo "ls $dest"` lists the five
programs, the five `.c` files and `cockpit.h`.

## 5. Healthy run

```sh
ssh -F "$work/ssh.conf" qnx-mcp-demo \
  'cd /data/home/qnxuser/qnx-mcp-demo/cluster && ./cockpit_launch --healthy >healthy-run.txt
   result=$?
   cat healthy-run.txt
   exit "$result"'
```

The launcher prints a `COCKPIT_READY` line with the process and channel IDs, then
one panel per frame:

```text
+------------------ CLUSTER frame  3 ------------------+
|  SPEED  51 km/h   GEAR D   ADAS FCW ready, 2 objects |
+------------------------------------------------------+
```

**Checkpoint.** All twelve frames render and the last line starts with
`DEMO_OK`. The bug is already in the code, but it stays hidden while the radar
answers.

## 6. Fault run

In a second terminal, the **operator terminal**, start the fault mode and leave
it running:

```sh
ssh -F "$work/ssh.conf" qnx-mcp-demo \
  'cd /data/home/qnxuser/qnx-mcp-demo/cluster && ./cockpit_launch'
```

**Checkpoint.** The panels stop part-way and no `DEMO_` line appears yet.
Nothing crashes. When the watchdog finally expires, the launcher prints a
`DEMO_HANG` line; if that happens before you finish, start the run again.

**Your output:**

```text
<COCKPIT_READY line and the last panel before the freeze>
```

Note the PIDs and channel IDs in `COCKPIT_READY`. You can check the assistant's
evidence against them.

## 7. Check the server without a chat

Before you add a GUI client, check the whole path with the repository's own
stdio client. While the fault run is frozen, run inside Linux:

```sh
cd "$repo"
uv run --frozen python scripts/manual_target_check.py \
  --profile "$work/qemu.local.yaml" \
  --audit-log "$work/audit/check.jsonl" \
  --file /data/home/qnxuser/qnx-mcp-demo/cluster/vehicle_fusion.c \
  --contains 'sent while holding state_lock' \
  --process-name cluster_display \
  --buffer-set qnx_mcp_cluster_fusion \
  --expect-end-in radar_svc
```

It calls `system_info`, `list_processes`, `read_system_log` and `read_file`,
and asks for a read outside the profile's read roots, which must be refused.

**Checkpoint.** Every line starts with `PASS`, including `PASS wait analysis`
(the top-ranked wait end is in `radar_svc`) and `PASS path denial`. A failure
names the tool and its error code; see [Troubleshooting](#troubleshooting).

## 8. Connect the MCP client

Add the server to your client as [client setup](clients.md) describes. The
command it runs inside Linux is:

```sh
/bin/sh /absolute/path/to/qnx-mcp-server/scripts/launch-mcp.sh --profile /absolute/private/qemu.local.yaml
```

The server talks MCP over stdin and stdout; it opens no network port.

Before the first request, make the client ask before every call. In Claude
Desktop that is the **Manual** permission mode; VS Code needs the workspace
policy from the client setup. The tools' read-only annotations do not make the
client ask.

With this profile the client lists sixteen tools, all read-only:

| Group | Tools |
| --- | --- |
| Observe | `system_info`, `list_processes`, `process_detail`, `cpu_usage`, `memory_usage`, `network_status`, `list_mounts`, `list_core_dumps`, `read_system_log`, `read_file` |
| Debug without stopping | `thread_locations` |
| Investigate over time | `capture_snapshot`, `compare_snapshots`, `analyze_waits`, `query_events`, `compare_artifacts` |

None of them starts, stops or changes anything on the target. The core-file
tools (`analyze_core`, `core_frame_variables`), `snapshot_backtrace` and the
four control tools appear only when a profile enables them; see the
[tool reference](tools.md).

**Checkpoint.** Ask for `system_info`, **decline** the call, and check that no
result came back. Ask again and approve it once. The result names
`"os": "QNX"`, your guest's architecture and `"sftp": true` under
`capabilities`.

## 9. Diagnose the freeze

While the fault run is frozen, open a fresh chat without attaching any source,
and ask:

> The instrument cluster stopped updating: `cluster_display` repeats its last
> frame while `vehicle_fusion` keeps logging heartbeats. Diagnose it using only
> the RuntimeLens tools. The sources `cluster_display.c`, `radar_svc.c`,
> `vehicle_fusion.c` and `cockpit.h` are staged in
> `/data/home/qnxuser/qnx-mcp-demo/cluster`. The programs log to the slog2
> buffer sets `qnx_mcp_cluster_display`, `qnx_mcp_cluster_fusion`,
> `qnx_mcp_cluster_radar` and `qnx_mcp_cluster_heartbeat`. Separate observed
> thread states from inferences and cite the source statements.

Approve each call after reading its arguments. An assistant chooses its own
order and wording, so your chat will differ. The steps below show what each tool
can contribute; ask for any call it skips. The JSON blocks are the arguments.

### 9.1 Follow the waits: `list_processes`

```json
{"name": "cluster_display", "samples": 3}
```

`name` matches part of the executable name. With `samples` above 1 the tool
reads the thread table several times and lists in `stable_waits` the waits that
held in every reading, which separates a stuck wait from one that merely passed
by. The result also holds a `wait_analysis` that follows the display's waits
into other processes. On the validated guest the states during the freeze were:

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

To see the rows of another process, call `list_processes` again with its
`name`, or `process_detail` with its `pid`.

**Checkpoint.** The display's three threads appear in `stable_waits`, and
`wait_analysis.ends` is not empty.

### 9.2 Read `wait_analysis`

| Field | What it holds |
| --- | --- |
| `edges` | One entry per blocked thread: its relation (`send`, `reply`, `mutex`, `join`), target process, channel and the `candidates` that could release it |
| `candidate_basis` | Per edge: `observed`, `inferred` or `possible` |
| `ends` | Where the chains stop, ranked: `untimed_wait`, `unresolved`, `not_visible`, `self_resolving` |
| `cycles` | Groups of threads that wait on each other |
| `limitations` | What this snapshot cannot tell |

On the validated guest the radar's `RECEIVE` and `CONDVAR` threads ranked first,
the heartbeat's `NANOSLEEP` thread ranked last, and there were no cycles. This is
a chain with a stuck end, not a deadlock cycle.

Read the basis before you believe a link:

- **Observed:** each thread's state, and for `SEND` and `REPLY` the peer
  *process* and channel. The `JOIN` target thread is observed too.
- **Inferred or possible:** which *thread* in the peer process will release a
  wait. `pidin`, which the tool parses, does not name it. When that process has
  exactly one other thread the analysis says `inferred`; otherwise it lists every
  candidate as `possible`.
- **Not visible:** who owns the mutex. Processes that the SSH account cannot see
  cannot be followed either.

A thread in `RECEIVE` is often just an idle server, as in `diag_svc`. The radar's
`RECEIVE` matters because the request chain leads to it and it waits on a
different channel from the one that takes requests.

### 9.3 Stuck or just slow: `capture_snapshot` and `compare_snapshots`

One reading says nothing about progress. Take two snapshots a few seconds
apart:

```json
{"names": ["cluster_display", "vehicle_fusion", "radar_svc"], "label": "frozen 1"}
```

```json
{"names": ["cluster_display", "vehicle_fusion", "radar_svc"], "label": "frozen 2"}
```

Each returns a `snapshot_id` that the server keeps in memory. Compare them:

```json
{"snapshot_ids": ["snapshot-xxxxxxxx", "snapshot-yyyyyyyy"]}
```

Per thread the result says whether the state changed and whether CPU time
advanced; per process, which log codes advanced and which did not. A state that
did not change is not called stuck by itself: CPU time and log codes are the
evidence.

**Checkpoint.** The display's threads show no CPU time advancing and no log
code advancing. In `vehicle_fusion` the heartbeat code 50 advances while the
work codes do not: the process is alive, but its requests make no progress.

### 9.4 Follow the chain: `analyze_waits`

```json
{"snapshot_id": "snapshot-yyyyyyyy"}
```

This builds the wait-for graph from the stored snapshot without reading the
target again. Every edge carries a `basis` and a `reason`, and every chain says
why it stops in `stop` and `stop_detail`. Expect the request worker's chain in
`vehicle_fusion` to stop with `mutex_owner_not_reported`: `pidin` does not say
who holds the mutex, so the tool stops instead of guessing. The radar sync
thread's own chain continues to `radar_svc`.

### 9.5 Correlate the requests: `query_events` and `read_system_log`

`query_events` merges several buffer sets in time order and filters them on the
host:

```json
{"buffer_sets": ["qnx_mcp_cluster_fusion", "qnx_mcp_cluster_radar"], "codes": [20, 21, 30, 31, 40]}
```

`read_system_log` reads one buffer set; with `severity_max` it returns only the
warnings:

```json
{"buffer_set": "qnx_mcp_cluster_radar", "severity_max": 3}
```

Look for the last radar request ID that was sent (code 20) and accepted
(code 30) but has no `answered` marker (code 21 or 31). Each entry carries a
`tid`. That is how you learn **which** fusion thread sent while holding
`state_lock` and which one then waited for it (code 40). The mutex owner comes
from these logs and the source, not from `pidin`.

Heartbeats go to their own buffer set, so they do not push the markers out of a
bounded read. They show that the process is alive, not that requests make
progress. A long result is cut to fit and the rest is kept as a
`runtimelens://` resource, named in `resource_uri`, to read page by page;
`query_events` also returns a `next_cursor`.

**Checkpoint.** The radar warning `radar front end lost after frame F` is
there, and the newest code 20 request has no code 21 after it.

**Your output:**

```json
<fusion and radar entries around the last request>
```

### 9.6 Confirm in the source: `read_file`

List the staged directory first, then page through the fusion source with line
numbers:

```json
{"path": "/data/home/qnxuser/qnx-mcp-demo/cluster"}
```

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

### 9.7 The explanation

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

## 10. Fix it and rerun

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

End the frozen run first (see [Clean up](#12-clean-up)), or wait for its
watchdog. Then run the repaired path with the radar still failing:

```sh
ssh -F "$work/ssh.conf" qnx-mcp-demo \
  'cd /data/home/qnxuser/qnx-mcp-demo/cluster || exit 1
   ./cockpit_launch --fixed >fixed-run.txt
   result=$?
   tail -4 fixed-run.txt
   exit "$result"'
```

Ask the assistant to confirm it with reads:

```json
{"path": "/data/home/qnxuser/qnx-mcp-demo/cluster/fixed-run.txt"}
```

```json
{"buffer_set": "qnx_mcp_cluster_fusion", "severity_max": 3}
```

**Checkpoint.** The later panels show `ADAS FCW UNAVAILABLE`, all twelve frames
render, the speed keeps updating and the last line starts with `DEMO_OK`. The
fusion warnings are code 23, `timed out; ADAS marked unavailable`.

**Your output:**

```text
<last panel and DEMO_OK line>
```

The radar is still broken: this change contains the failure, it does not repair
the radar. A timeout also does not cancel the radar's pending request. If a late
reply finds the requester gone, `radar_svc` logs a warning (code 32); this
sample never exercises that path.

## 11. Optional, lab only: let the assistant act

Skip this section unless you are on a throwaway lab guest. Everything above is
read-only; the **control tier** changes the target. It is off unless a profile
enables it, and it acts only on the processes and commands the profile lists.
Keep it in a separate profile so your read-only setup stays as it is.

Create `$work/qemu-control.local.yaml`:

```yaml
target_id: qemu-lab-control
host: 127.0.0.1
port: 22222
user: qnxuser
key_path: keys/client_ed25519
known_hosts: keys/known_hosts
arch: x86_64
read_roots:
  - /data/home/qnxuser/qnx-mcp-demo
control:
  enabled: true
  processes: [cluster_display, vehicle_fusion, radar_svc, diag_svc]
  actions:
    cluster_fixed:
      argv: [./cockpit_launch, --fixed]
      cwd: /data/home/qnxuser/qnx-mcp-demo/cluster
```

Point a second client entry at it (`--profile $work/qemu-control.local.yaml`).
The client now lists four more tools: `set_thread_priority`,
`set_thread_runmask`, `signal_process` and `run_action`. Their annotations say
they are not read-only, and `signal_process` and `run_action` are marked
destructive. Keep the client in its ask-every-time mode.

Start a fresh fault run in the operator terminal, then ask the assistant to end
the frozen display and run the repaired cockpit:

```json
{"pid": 1234, "signal": "TERM"}
```

for `signal_process`, with the display's PID from `COCKPIT_READY` or
`list_processes` in place of `1234`. The server first checks with `pidin` that
the PID belongs to an allowlisted program and refuses with
`process_not_allowed` otherwise. Then:

```json
{"name": "cluster_fixed"}
```

for `run_action`. The client only names the action; the command is the one the
profile wrote.

**Checkpoint.** `signal_process` reports `delivered: true` and
`still_exists: false`; the operator terminal prints a `DEMO_HANG` line that
names the signal, and the launcher stops the other services. `run_action`
reports `exit_code` 0 and its `stdout` ends with the `DEMO_OK` line. Every
control result lists its `side_effects`.

The ordinary account can signal its own processes, which is all this section
needs. `set_thread_priority` and `set_thread_runmask` use `slay`, which on the
validated guest changed nothing for the ordinary account: they report
`slay_matched: 0` and `applied: false`. Changing another process's priority
needs more privilege than an ordinary account; the profile field
`lab_privileged` exists for that on lab targets only, with the conditions in the
[tool reference](tools.md#control-tier-opt-in-changes-the-target). Do not set it
on a target that matters. Remove the control profile's client entry when you
are done.

## 12. Clean up

If a faulty run is still frozen, end the display from the operator side. The
launcher then stops the other services:

```sh
ssh -F "$work/ssh.conf" qnx-mcp-demo 'slay cluster_display'
```

Ask the assistant to check that no sample process is left:

```json
{"name": "cluster_display"}
```

Repeat with `vehicle_fusion`, `radar_svc` and `diag_svc`. Then remove the staged
files, shut the guest down and remove the server entries from your client if you
added them only for this codelab:

```sh
ssh -F "$work/ssh.conf" qnx-mcp-demo 'rm -r /data/home/qnxuser/qnx-mcp-demo/cluster'
rm -r "$work/cluster-build"
```

The server's audit log stays on your host, by default in
`~/.local/state/qnx-mcp/audit.jsonl` (or under `$XDG_STATE_HOME`), and the
check from step 7 wrote `$work/audit/check.jsonl`. String arguments appear there
only as digests. Review the logs, keep them private, and delete them when you no
longer need them.

## Troubleshooting

| Symptom | Check |
| --- | --- |
| `path_denied` from `read_file` | The path is outside `read_roots`, or is a symlink |
| `list_processes` returns no sample process | The watchdog ended the run, or the server's SSH account differs from the one that started it |
| Status is `partial` | Read `warnings` and `missing`: some evidence was unavailable or clipped |
| A result ends with `resource_uri` | It was cut to fit; read the `runtimelens://` resource page by page |
| `disabled_on_target` | A control tool was called with a profile that does not enable control |
| `process_not_allowed` | The PID's program is not in `control.processes`, or the PID now belongs to another program |
| The client runs a tool without asking | Set the permission mode or policy again for this chat |
| Host key rejected after a reboot | Verify the new key from the console, as in the guest setup |

If you serve several targets at once with `--target-set`
([target sets](target-sets.md)), every call also takes a `target` argument. This
codelab uses one profile, so no call needs it.

## What was checked

[Manual verification](manual-testing.md) records the sample's fault, `--healthy`
and `--fixed` runs on x86_64 and aarch64 QEMU guests, the four core tools through
a stdio MCP client, and the wait analysis during the freeze. The
[tool reference](tools.md#what-the-validated-x86_64-guest-showed) records
`compare_snapshots` and `analyze_waits` on a frozen display. This codelab's
commands have not yet been run end to end as written, the control-tier section
has not been run against this sample, and no run of this sample in a graphical
MCP client is recorded.
