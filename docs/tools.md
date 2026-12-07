# Tool reference

Every tool runs only fixed commands that the server builds. A client never
sends a shell string, a flag or a path to run. The only client values that reach
a target command line are integers (a process ID, and for the control tier a
thread ID, priority or run mask) and members of fixed lists. Every call is
audited, every result uses the same envelope (`target_id`, `observed_at`,
`status`, `warnings`, `truncated`, `missing`, `resource_uri`), and target text is
returned as data.

Visibility follows the SSH account. A non-root account sees its own processes
and fewer details of others. Results say so in `visibility` or `warnings`.

## Observe

| Tool | Runs on the target | Notes |
| --- | --- | --- |
| `system_info` | `uname -srm`, `uname -p`, `pidin info`; SFTP `lstat` of each configured utility | `capabilities.utilities` says which utilities exist. |
| `list_processes` | `pidin -v -F "%a\|%b\|%p\|%J\|%80B\|%n"`, once or up to 5 times | `samples` and `interval_ms` give `stable_waits`: waits that held in every reading. |
| `process_detail` | `pidin -p PID -v -F ...`, `pidin -p PID -F "%a\|%A"`, `pidin -p PID fds` | Arguments, threads with IPC waits, file descriptors and side-channel connections. The environment is never read. |
| `cpu_usage` | `pidin -F "%a\|%b\|%p\|%J\|%z\|%l\|%n"` twice, 1-5 s apart; `pidin info` | Per-thread CPU time diffed; `ready_without_cpu` lists READY threads that got under 1% of a CPU. |
| `memory_usage` | `pidin -F "%a\|%b\|%c\|%d\|%m\|%n"`, `pidin info` | Code, data and stack per process, sorted, top N. |
| `network_status` | `ifconfig`, `netstat -rn`, `netstat -an` | Interfaces, routes, Internet sockets; UNIX sockets only counted. |
| `list_mounts` | `mount`, `df -P`; SFTP listing of `/dev` names | Names only; nothing under `/dev` is opened. |
| `list_core_dumps` | SFTP listing of the profile's `dump_dir` | Name, size and time; dump contents are not read. |
| `read_system_log` | `slog2info -f -s -t` | Unchanged. |
| `read_file` | SFTP under `read_roots` | Unchanged. |

## Debug without stopping the target

| Tool | Runs | Notes |
| --- | --- | --- |
| `thread_locations` | `pidin -p PID -v -F ...`, `pidin -p PID regs`, `pidin -p PID mem`; host `addr2line` | Each thread's instruction and stack pointer, the module and offset it falls in, and function and source line when `symbols` is configured. Other register values are not returned. Select by `pid` or by an exact process `name`. |
| `analyze_core` | SFTP copy of one core from `dump_dir` or `snapshot_dir`; host gdb in batch mode | Advertised only when `symbols.gdb` is set. Fixed gdb commands: no init files, no auto-loaded scripts, no debuginfod, frame arguments not printed, then `thread apply all bt 32`. The host copy is deleted after. |

## Investigate over time

| Tool | Runs | Notes |
| --- | --- | --- |
| `capture_snapshot` | `pidin -v -F "%a\|%b\|%p\|%J\|%80B\|%n"`, `pidin -F "%a\|%b\|%p\|%J\|%z\|%l\|%n"`, `slog2info -f -s -t` | Select by `pids` or exact `names`. Keeps each thread's state, priority, block and CPU time, and per process the count of log entries by buffer set and code. The snapshot lives in server memory (16 at most, oldest dropped) and is bound to its target. |
| `compare_snapshots` | Nothing | Two to eight snapshots of one target, in capture order. Per thread: state, priority and CPU time deltas. Per process: which log codes advanced. A thread whose state did not change is not called stuck: CPU time and log codes are the evidence of progress. |
| `analyze_waits` | Nothing with `snapshot_id`; otherwise the `list_processes` query | Follows who waits on whom from `pid` or from every blocked thread, up to `max_depth`. Each edge says `observed` (pidin named the peer) or `inferred`, with the reason. Each chain says why it stops: end of waits, a process that is not visible, a mutex owner pidin did not report, a network stack, the depth limit, or a cycle. Only a cycle of observed edges is reported as observed. |
| `query_events` | `slog2info -f -s -t` | Several buffer sets merged in time order. `contains`, `codes`, `pid`, `since_epoch_ms` and `until_epoch_ms` are applied on the host; nothing the client sends reaches the command line. Pages with `cursor`; the cursor is tied to the same filters. A buffer set that was not seen is listed in `missing`. |
| `compare_artifacts` | SFTP `lstat`, `realpath` and read under `read_roots` | sha256 of the target file and, for ELF, the class, machine, type, GNU build ID, interpreter and `DT_NEEDED`, parsed on the host without running anything. With `host_file`, the same for a base name found in `symbols.dirs`. The verdict is `identical`, `same_build_id`, `different_build` or `different_bytes`. |
| `core_frame_variables` | SFTP copy of one core, host gdb; for a snapshot core also `pidin -p PID -v -F ...` and `pidin -p PID mem` | Advertised only when `symbols.gdb` is set. Same gdb safety flags as `analyze_core`, then `thread N`, `frame N`, `info args`, `info locals` and four words at the stack pointer. Values are print-limited. A thread that is not in the core is refused with `thread_not_found`. |

The investigation tools are read-only (`readOnlyHint: true`).

### Resources

A result cut to fit a response stores the full result in server memory and
names it in `resource_uri`, also returned as an MCP resource link. Read it with
`resources/read`; each page holds up to 100 items and names the next page.
`resources/list` lists what is stored. URIs look like
`runtimelens://events/<id>/<page>`. Up to 16 results are kept, oldest dropped,
and nothing survives a server restart. `read_system_log`, `capture_snapshot`
and `query_events` use them.

### Missing information

`missing` lists what a result does not cover, each with a `reason` and a
`scope`:

| Reason | Meaning |
| --- | --- |
| `unsupported_on_target` | The target lacks the utility, or the frame has no symbols to resolve. |
| `permission_denied` | The account could not read it. |
| `truncated` | The result was cut; `next_cursor` continues it where a tool pages. |
| `not_found` | The tool searched and found nothing. Status stays `ok`. |

## Opt-in, with side effects

| Tool | Runs | Side effects |
| --- | --- | --- |
| `snapshot_backtrace` | `pidin -p PID mem`, `dumper -I -p PID -d SNAPSHOT_DIR`, SFTP copy, host gdb | dumper pauses the process while it writes the core, and the core file stays in `snapshot_dir` on the target. Advertised only when a profile sets `allow_snapshots`. Its MCP annotation is not read-only. |

No tool sets a breakpoint, steps, attaches a debugger to a live process, or
writes memory or registers.

## Control tier: opt-in, changes the target

These four tools exist only for a target whose profile sets
`control.enabled: true`. On any other bound target they return
`disabled_on_target`, and a server with no such target does not list them.
Their MCP annotations say `readOnlyHint: false`; `signal_process` and
`run_action` also say `destructiveHint: true`, because they can end or stop a
process.

A tool that acts on a process first runs `pidin -p PID -v -F ...` and refuses
with `process_not_allowed` unless the executable's base name is in
`control.processes`. The lookup runs on every call, right before the command,
so a PID that now belongs to another program is refused. A PID can still be
reused between that lookup and the command; keep the list short.

| Tool | Runs on the target | Result |
| --- | --- | --- |
| `set_thread_priority` | `slay -f -m pid [-T TID] -P PRIO[f\|r\|o] PID` | Each thread's priority and policy before and after, read with `pidin`, and `applied`. Priority 1-63; policy `fifo`, `rr` or `other`, or unchanged. |
| `set_thread_runmask` | `slay -f -m pid [-T TID] -R 0xMASK PID`, then `pidin -p PID -F "%a\|%b\|%i\|%n"` | The run masks `pidin` shows, and `applied`, which is null when the account cannot read them. |
| `signal_process` | `kill -SIG PID` (the target shell's builtin) | Whether the process still exists and its thread states. Signals: TERM, KILL, INT, HUP, USR1, USR2, STOP, CONT. After TERM, KILL, INT or HUP the process is checked a few times. |
| `run_action` | One command from `control.actions`, exactly as the profile writes it | Exit status and bounded output, or the PID of a background command. The client only names the action. |

`-m pid` makes slay match the PID only, never a process name. Every control
result carries `side_effects`. The audit log records each control command with
its PID, thread ID, priority and run mask as numbers; the signal, policy and
action name are recorded as SHA-256 digests, like every string argument.

```yaml
control:
  enabled: false                # true advertises the four tools for this target
  processes: [diag_svc, cluster_display]    # executable base names it may act on
  actions:                      # owner-written commands; run_action names one
    restart_cockpit:
      argv: [./cockpit_launch, --starve-fixed]
      cwd: /data/home/qnxuser/app       # optional; absolute, not /dev or /proc
      detach: true              # start in the background and return its PID
utilities:
  slay: /system/bin/slay
```

A profile refuses `user: root` unless it also sets `lab_privileged: true`, and
`lab_privileged` is refused unless `control.enabled` is true and the user is root.
It exists for lab targets, where QNX 8 lets only a privileged account change
another process. With it every tool on that target runs as root, so results
show more than the non-root account sees, and the control tools are no longer
held back by the target's own permissions: only `control.processes` and
`control.actions` limit them. Do not set it on a target that matters.

### What the lab guest allowed the non-root account

Checked as `qnxuser` on the x86_64 QEMU guest, on processes the check started:

- `kill` works on the account's own processes. STOP shows the threads as
  STOPPED until CONT; a thread blocked in a kernel call keeps its blocked state
  in `pidin` while stopped. Signalling pid 1 or a root process is refused.
- `slay` finds no process for this account, by PID or by name
  (`slay -p PID` prints `Unable to find process`). With `-P`, `-R`, `-h` or `-u`
  it prints nothing and still exits 0, and nothing changes. The guest's
  `/proc/PID/as` files are mode `0000`, also for the account's own processes,
  which is the likely cause. `set_thread_priority` therefore reports
  `applied: false` there, and priority above the account's limit could not be
  tested. An account granted only the needed abilities was not tried.
- With a privileged lab account, on the same guest:
  `slay -f -m pid -T TID -P PRIO` changed the thread's priority and `pidin` read it back; slay exits 1 there, the
  number of processes it acted on, which the tools accept. `slay -R` exits 1
  too, but `pidin` prints no run-mask column for that account either, so
  `set_thread_runmask` still reports `applied: null`.
- `pidin` prints an empty run-mask column (`%i`) for this account, so
  `set_thread_runmask` reports `applied: null` there.
- `tracelogger` is refused (`tracelog_start: Operation not permitted`), so no
  tool uses it.
- `pdebug` starts as the account, but it cannot attach to or start a process:
  `open of /proc/PID/as failed: Operation not permitted`, for the account's own
  processes too. No live-debugging tool (attach, breakpoints, stepping) is
  shipped. `pdebug` has no option to choose the address it listens on; with a
  TCP port it listens on every interface.

## Linux targets

A profile with `os: linux` uses the same SSH/SFTP transport, account rules,
`read_roots`, audit log and output caps. Ten tools run there; every other tool
is refused with `unsupported_on_target` before any connection is made. Only two
commands run on the target, with fixed arguments: `uname -srm` and
`journalctl -o json --no-pager -q -r -n 5000 --output-fields=...`. Everything
else is read over SFTP and parsed on the host. Process environments are never
read, and `read_file` still refuses `/proc` and `/dev`.

| Tool | Reads | What it cannot see |
| --- | --- | --- |
| `system_info` | `uname -srm`; `/proc/cpuinfo`, `/proc/meminfo`; SFTP `lstat` of `uname` and `journalctl` | `os` is `Linux`. Free memory is `MemAvailable`, exact in kB. |
| `list_processes` | `/proc`, then each `/proc/PID/task/TID/stat` and `wchan` | The executable is the kernel's task name (`comm`, at most 15 characters). Processes hidden by `hidepid` or another PID namespace are not listed. |
| `process_detail` | The above for one PID; `/proc/PID/cmdline`; `readlink` of each `/proc/PID/fd/N` (up to 512) | Another user's descriptors (`permission_denied`). Sockets and pipes show only `socket:[inode]` or `pipe:[inode]`; no peer. |
| `network_status` | `/proc/net/{dev,route,ipv6_route,fib_trie,if_inet6,tcp,tcp6,udp,udp6,unix}`; `/sys/class/net/NAME/{flags,mtu,operstate,address}` | Owning processes of sockets. An IPv4 address is attributed to the interface of the longest on-link route that holds it, because `/proc` names no interface for one. |
| `read_file` | SFTP under `read_roots`, as on QNX | `/proc` and `/dev`. |
| `read_system_log`, `query_events` | `journalctl`, newest 5000 entries; filters run on the host | Entries the account may not read: without the `systemd-journal` or `adm` group, the system journal (`permission_denied`). No `journalctl` or no journal files gives a `missing` entry with `unsupported_on_target`, not an error. |
| `capture_snapshot` | One `/proc` task read and one `journalctl` read | CPU time is `utime + stime` at 100 ticks per second (USER_HZ; the target's value cannot be read over SFTP). |
| `compare_snapshots` | Nothing; works on stored snapshots | As on QNX. |
| `analyze_waits` | A stored snapshot or a fresh `/proc` read | See below. |

Mappings onto the shared schemas:

- A thread's `state` is the Linux letter (`R`, `S`, `D`, `T`, `t`, `Z`, `I`).
  `blocked_on.raw` is its `wchan`, the kernel function it sleeps in, with
  `kind: other`; `availability` is `unknown` where the kernel prints `0`
  (threads this account may not trace, or not asleep). `priority` is the
  kernel's priority field (20 + nice for normal threads, negative for
  real-time), and `policy` is `other`, `fifo`, `rr`, `batch`, `idle` or
  `deadline`.
- Logs: `buffer_set` is `SYSLOG_IDENTIFIER` (else `_COMM`), `buffer` is
  `_SYSTEMD_UNIT`, `severity` is the syslog `PRIORITY` (0-7), `pid` is `_PID`
  and `tid` is `TID` or 0. journald has no numeric message code, so `code` is
  always 0, and log tallies in snapshots count entries per identifier.
- `process_detail` descriptors have `side_channel: false` and no `server_pid`;
  `server` and `raw` hold the link text.

Waits: Linux reports no IPC peer. The only waits `analyze_waits` starts from
are futex waits (`S` with `wchan` `futex_*`) and uninterruptible waits (`D`).
A futex wait may be a mutex, a condition variable or a thread join, and the
kernel does not name its holder, so each other thread of the process becomes a
`possible` edge and the chain stops with `mutex_owner_not_reported`. A futex
shared between processes is not followed. A `D` wait ends its chain with the
kernel function and no edge. No edge is `observed` and no cycle is reported.
`list_processes` gives the same futex edges in `wait_analysis`, and with
`samples` a thread in `S` or `D` whose `wchan` held in every reading is a
stable wait.

Checked on a throwaway Debian container with a non-root account in the
`systemd-journal` group: all ten tools answered, a thread blocked on a held
lock showed as a futex wait with `possible` edges to its siblings, another
user's descriptors came back as `permission_denied`, and QNX-only tools were
refused. Before the journal files were made readable by that group,
`read_system_log` returned a `missing` entry instead of failing.

## Profile fields

```yaml
# Optional; defaults shown where one exists.
dump_dir: /var/dumps            # where dumper writes crash cores on this target
symbols:                        # host side; nothing here reaches the target
  dirs: [/abs/build/out, /abs/sdk/target/x86_64/lib]   # unstripped binaries
  addr2line: /abs/sdk/host/usr/bin/ntox86_64-addr2line
  gdb: /abs/sdk/host/usr/bin/ntox86_64-gdb
  qnx_host: /abs/sdk/host        # the SDK gdb needs QNX_HOST and QNX_TARGET;
  qnx_target: /abs/sdk/target    # default: the server's own environment
allow_snapshots: false          # true also needs snapshot_dir and symbols.gdb
snapshot_dir: /data/home/qnxuser/app/cores   # must lie inside a read root
utilities:                      # add ifconfig, netstat, mount, df, dumper paths if they differ
  dumper: /system/bin/dumper
  # os: linux profiles start from uname: /usr/bin/uname and journalctl: /usr/bin/journalctl
```

Host tools run without a shell, with a minimal environment (`PATH`, `LC_ALL`,
`HOME` set to a private temp directory, and the two QNX variables). A module
name reported by the target is used only as a base name, must match a strict
pattern, and must resolve to a regular file directly inside a symbols directory.

## What the validated x86_64 guest showed

Checked with the non-root account on the x86_64 QEMU guest:

- `hogs` printed no CPU or names for processes of other users, and `showmem` is
  not shipped. `cpu_usage` and `memory_usage` use `pidin` instead.
- `pidin channels` and `pidin timers` printed no rows for this account, so
  `process_detail` does not include them. A RECEIVE thread still shows its
  channel, and side-channel connections show the server PID and channel.
- `pidin backtrace` needs `libbacktrace.so.1`, which the guest does not ship.
- `dumper -p` worked as the account on its own process. The core had no link
  map and no readable stack memory past the first frame, so
  `snapshot_backtrace` gives each thread's top frame, symbolized from the load
  bases `pidin mem` reported just before the dump. Deeper frames are dropped
  with a warning. A core from a root dumper may carry full stacks; that was not
  checked.
- The guest's dump directory (`/var/dumper`) is not readable by the account,
  so `list_core_dumps` returns an empty list with a warning there.
- No thread pause was seen while `pidin regs` or `pidin mem` read a busy
  process in a short lab check; a pause during `dumper` was. This is a
  qualitative check, not a guarantee.
- The aarch64 register names (`pc`, `sp`) are parsed but were not checked on an
  aarch64 guest.
- `compare_snapshots` on a frozen display process showed its threads'
  CPU time and log codes not advancing, while a neighbour's heartbeat code
  advanced and its work codes did not. `analyze_waits` on the same snapshot
  followed the display's wait to the fusion process and stopped where pidin did
  not report a mutex owner.
- A crashed process's slog2 buffer set disappeared shortly after the crash.
  Query its buffer set with `query_events` soon after the crash; a later query
  lists it in `missing` as `not_found`.
- In a core the account took itself, the stack beyond the registers read as
  fill bytes. `core_frame_variables` resolved the function and the names of
  locals, marked `stack_readable: false` and listed `permission_denied`.
  A thread blocked in libc stops at a libc frame without symbols.
- The guest clock ran a few seconds behind the host's. Give
  `since_epoch_ms` and `until_epoch_ms` in target time.
