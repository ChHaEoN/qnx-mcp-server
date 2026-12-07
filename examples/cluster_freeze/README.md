# Instrument-cluster freeze

A simulated cockpit for development only, written for this project. It makes no
safety claim. The instrument cluster shows speed, gear and the forward-collision
warning (FCW) status. After a few frames, the front radar's simulated front end
stops. The radar only feeds ADAS, yet the whole cluster freezes, speedometer
included, while `vehicle_fusion` keeps logging `heartbeat N: vehicle_fusion alive`.

```text
cluster_display ── GET_PANEL / GET_TELLTALES ──> vehicle_fusion ── GET_OBJECTS ──> radar_svc
  tid 1  main: JOIN on the panel thread          tid 1  request worker            tid 1  request loop
  tid 2  panel thread, refresh every 500 ms      tid 2  radar sync                tid 2  front end
  tid 3  telltale thread, poll every 500 ms      tid 3  heartbeat
diag_svc: two RECEIVE threads, one DTC thread   cockpit_launch: starts, waits and stops the rest
```

**The bug.** The radar-sync thread takes `state_lock`, then calls `radar_svc`
with `MsgSend` and no deadline. `radar_svc` accepts the request and defers its
reply until the next radar frame. Once the front end has stopped, that frame
never arrives. The request worker then waits for `state_lock`. One cluster
request has been received and is waiting for its reply (REPLY); the other has
not been received yet (SEND).

On the tested QEMU guest the faulty run showed these states:

| Thread | `pidin` state and Blocked field | Meaning |
| --- | --- | --- |
| `cluster_display` 1 | `JOIN` `2` | Waits for the panel thread. |
| `cluster_display` 2, 3 | `REPLY` / `SEND` to `vehicle_fusion` channel 1 | One request accepted, one not yet received. |
| `vehicle_fusion` 1 | `MUTEX?` and a sync ID | Waits for `state_lock`; `pidin` names no owner. |
| `vehicle_fusion` 2 | `REPLY` to `radar_svc` channel 1 | The radar accepted the object request. |
| `vehicle_fusion` 3 | `NANOSLEEP` | Heartbeat; it wakes by itself. |
| `radar_svc` 1 | `RECEIVE` `2` | Waits on its private frame channel, not the request channel. |
| `radar_svc` 2 | `CONDVAR` | The front end waits for re-initialisation. |
| `diag_svc` 1, 2 | `RECEIVE` `1` | Idle server, unrelated to the freeze. |
| `diag_svc` 3 | `NANOSLEEP` | Stores a trouble code every 500 ms; unrelated. |

The launcher, `cockpit_launch`, has nine modes:

| Command | Radar | Fusion | Result |
| --- | --- | --- | --- |
| `./cockpit_launch` | Front end lost after frame 10 | Holds the lock, no deadline | Panel freezes; `DEMO_HANG` after the display watchdog. |
| `./cockpit_launch --healthy` | Keeps running | Holds the lock, no deadline | 12 frames with live radar data; `DEMO_OK`. |
| `./cockpit_launch --fixed` | Front end lost after frame 10 | Releases the lock and waits at most 2 s | 12 frames, ADAS shown unavailable; `DEMO_OK`. |
| `./cockpit_launch --crash` | Keeps running | As `--healthy` | `diag_svc` crashes on its sixth trouble code; `DIAG LOST` telltale; `DEMO_FAULT`. |
| `./cockpit_launch --crash-fixed` | Keeps running | As `--healthy` | The bad code is dropped with a warning; `DEMO_OK`. |
| `./cockpit_launch --starve` | Keeps running | As `--healthy` | A self-test in `diag_svc` stalls the panel; `FRAME LATE` telltale; `DEMO_FAULT`. |
| `./cockpit_launch --starve-fixed` | Keeps running | As `--healthy` | The self-test runs on CPU 0 below the cluster's priority; `DEMO_OK`. |
| `./cockpit_launch --units` | Keeps running | Converts to the unit in `cockpit.conf` | Speed shown in mph under a km/h label; `DEMO_FAULT`. |
| `./cockpit_launch --units-fixed` | Keeps running | Refuses a unit other than km/h | Speed in km/h; `DEMO_OK`. |

A fault run ends with `DEMO_FAULT` and its symptom. The launcher reads the last
speed the display showed and compares it with the simulated vehicle's 60 km/h.

A telltale appears in the panel's bottom border, for example
`+------------------ DIAG LOST -------------------------+`. The crash and
units modes render as many frames as the watchdog has seconds, so the cockpit
runs for half the watchdog and can be inspected while it runs. The other modes render 12
frames. The display's threads run only on CPU 1 (`CLUSTER_RUNMASK`) when the
guest has two or more CPUs.

## Build and stage

Compile from Linux with the SDK environment loaded and keep the binaries in your
private lab:

```sh
repo=/absolute/path/to/qnx-mcp-server
mkdir -p "$work/cluster-build"
for p in radar_svc vehicle_fusion cluster_display diag_svc cockpit_launch; do
  qcc -Vgcc_ntox86_64 -Wall -Wextra -O0 -g \
    -o "$work/cluster-build/$p" "$repo/examples/cluster_freeze/$p.c" -lslog2
done
```

For the [aarch64 guest](../../docs/qemu-aarch64.md), use `-Vgcc_ntoaarch64le`.

The display's watchdog defaults to 30 seconds and ends a frozen run. Services
stop 3 seconds later and the launcher 5 seconds later. For interactive
approvals, add `-DWATCHDOG_SECONDS=900` to every build; 900 is the limit.

The staging directory is inside the profile's read root. A snapshot guest
discards it on exit, so create it after every boot:

```sh
ssh -F "$work/ssh.conf" qnx-mcp-demo 'mkdir -p /data/home/qnxuser/qnx-mcp-demo/cluster'
```

Use the [lab SSH configuration](../../docs/qemu.md) and SFTP to upload the five
binaries, the five C files, `cockpit.h` and `cockpit.conf` to
`/data/home/qnxuser/qnx-mcp-demo/cluster`. Make the binaries executable. Run the
launcher from that directory, because it starts `./radar_svc` and the other
programs by relative path.

## Diagnose the freeze

Start the faulty run in an operator terminal. It prints a `COCKPIT_READY` line
with the PIDs and channel IDs, then a panel every 500 ms until the freeze:

```sh
ssh -F "$work/ssh.conf" qnx-mcp-demo \
  'cd /data/home/qnxuser/qnx-mcp-demo/cluster && ./cockpit_launch'
```

```text
+------------------ CLUSTER frame  3 ------------------+
|  SPEED  51 km/h   GEAR D   ADAS FCW ready, 2 objects |
+------------------------------------------------------+
```

Open a fresh assistant chat with the [approval policy](../../docs/clients.md),
leave the sources out of the attachments and approve each read:

> The instrument cluster stopped updating: `cluster_display` repeats its last
> frame while `vehicle_fusion` keeps logging heartbeats. Diagnose it using only
> the QNX MCP tools. The sources `cluster_display.c`, `radar_svc.c`,
> `vehicle_fusion.c` and `cockpit.h` are staged in
> `/data/home/qnxuser/qnx-mcp-demo/cluster`. The programs log to the slog2
> buffer sets `qnx_mcp_cluster_display`, `qnx_mcp_cluster_fusion`,
> `qnx_mcp_cluster_radar` and `qnx_mcp_cluster_heartbeat`. Separate observed
> thread states from inferences and cite the source statements.

The prompt names the files and buffer sets to save calls. `read_file` on the
staged directory also lists its files, and its `first_line` and `line_numbers`
let the assistant cite source lines without counting them.

`list_processes` with name `cluster_display` returns the display threads and a
`wait_analysis` that follows their waits into the other processes. It ranks the
radar's `RECEIVE` and `CONDVAR` threads first as untimed waits, and the
heartbeat's `NANOSLEEP` last because it wakes by itself. Candidate threads are
marked `possible`: `pidin` names the peer process, not the peer thread, and gives
no MUTEX owner. `read_system_log` with buffer sets `qnx_mcp_cluster_fusion` and
`qnx_mcp_cluster_radar` links the request IDs. Heartbeats go to their own buffer
set, so they do not push these phase markers out of a bounded read. The entries'
thread IDs show which fusion thread logged `sent while holding state_lock` and
which logged `waiting for state_lock`. Faults are logged at warning severity, so
`severity_max` 3 on the radar buffer set returns the `front end lost` marker.
`read_file` on `vehicle_fusion.c` shows `sync_radar_holding_lock`. The mutex owner
comes from those logs and the source, not from `pidin`.

## Manual fix and rerun

The fixed path, `sync_radar_with_deadline`, releases `state_lock` before the call
and sets `TimerTimeout(CLOCK_MONOTONIC, _NTO_TIMEOUT_SEND | _NTO_TIMEOUT_REPLY,
…)` for 2 seconds. On `ETIMEDOUT` it marks ADAS unavailable. The radar keeps
failing, but the cluster keeps updating its speed:

```sh
ssh -F "$work/ssh.conf" qnx-mcp-demo \
  'cd /data/home/qnxuser/qnx-mcp-demo/cluster || exit 1
   ./cockpit_launch --fixed >fixed-run.txt
   result=$?
   tail -4 fixed-run.txt
   exit "$result"'
```

Expect `ADAS FCW UNAVAILABLE` in the later frames and a final `DEMO_OK` line.
Have the assistant read `fixed-run.txt` and confirm that the cockpit processes
have exited. The timeout does not cancel the radar's pending request.
`radar_svc` logs an error if a late reply finds the requester gone; this sample
never exercises that path. `--healthy` shows that the bug stays hidden while the
radar answers.

## Three more faults

Each fault logs to its own slog2 buffer set. Start the run, then ask the
assistant to diagnose it with the QNX MCP tools while the cockpit still runs.

**`--crash`: unchecked index.** `record_dtc` in `diag_svc.c` uses the frame's
`dtc` field as an index into `dtc_catalogue` without checking it against
`DTC_COUNT`. In this mode the simulated gateway forwards one code it cannot map
as its raw SAE value, `0xc14100`, and `diag_svc` ends with `SIGSEGV`. The
cluster keeps rendering and shows `DIAG LOST`. The run ends with
`DEMO_FAULT diag_svc crashed with signal 11`. `--crash-fixed` sends the same
frames through `record_dtc_checked`, which logs `not in the catalogue; dropped`
at warning severity.

- `read_system_log` on `qnx_mcp_cluster_diag` ends with
  `diag frame 6 from ecu 0x12: dtc 0xc14100` and no `stored as` line.
- `severity_max` 3 returns the launcher's error on `qnx_mcp_cluster_launch`,
  `diag_svc (pid N) ended by signal 11 (segmentation violation)`, and the
  display's `diag_svc request N failed (errno 3); DIAG telltale on`.
- `list_processes` with name `diag_svc` no longer lists the run's PID.
- `read_file` on `diag_svc.c` shows the unchecked index.

The lab guest runs no `dumper`, and `procnto` logged nothing for the crash.
On the lab, `slogger2` dropped the buffer of an ended `diag_svc` once later
processes registered theirs, so read it while the run is still going.

**`--starve`: priority on a shared core.** After 2.5 s, the flash self-test in
`diag_svc` sets its run mask to CPU 1 and its priority to 20, then busy-loops
for a third of the watchdog. The display's threads run on CPU 1 at the default
priority 10, so the panel stops until the self-test ends. The first frame after
it carries `FRAME LATE`. Priority 20 needs no privileges: on the lab guest
`qnxuser` may set priorities up to 63. `--starve-fixed` runs the self-test on
CPU 0 (`SELFTEST_FIXED_RUNMASK`) at priority 8, so the panel keeps its refresh.

- `list_processes` with name `cluster_display` shows threads 2 and 3 `READY` at
  priority 10, not blocked on any peer. With name `diag_svc` it shows a thread
  `RUNNING` at priority 20.
- `read_system_log` on `qnx_mcp_cluster_selftest` gives
  `flash self-test started: priority 20, run mask 0x2`. Afterwards the display
  logs `panel frame N late` at warning severity.
- `read_file` on `diag_svc.c` and `cockpit.h` shows `SELFTEST_RUNMASK` and
  `CLUSTER_RUNMASK` naming the same CPU.

**`--units`: configuration.** In this mode the launcher hands `cockpit.conf` to
`vehicle_fusion`. It says `speed_unit=mph`, so `panel_speed` converts the speed
to mph, but it still travels in `speed_kph` and the display labels it km/h.
Without the file, or with `speed_unit=kmh`, the speed stays in km/h.
`--units-fixed` reads the same file but `keep_panel_in_kmh` refuses the unit,
logs a warning and sends km/h.

- `read_file` on `cockpit.conf` shows `speed_unit=mph`.
- `read_system_log` on `qnx_mcp_cluster_config` gives
  `cockpit.conf loaded: speed_unit=mph; panel speed sent in mph`.
- `read_file` on `vehicle_fusion.c` and `cluster_display.c` shows the conversion
  and the fixed `km/h` label.
