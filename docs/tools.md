# Tool reference

Every tool runs only fixed commands that the server builds. A client never
sends a shell string, a flag or a path to run. The only client values that reach
a target command line are integers (a process ID, and for the control tier a
thread ID, priority or run mask) and members of fixed lists. Every call is
audited, every result uses the same envelope (`target_id`, `observed_at`,
`status`, `warnings`, `truncated`), and target text is returned as data.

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
  tested. A root account, or an account granted the needed abilities, was not
  tried.
- `pidin` prints an empty run-mask column (`%i`) for this account, so
  `set_thread_runmask` reports `applied: null` there.
- `tracelogger` is refused (`tracelog_start: Operation not permitted`), so no
  tool uses it.
- `pdebug` starts as the account, but it cannot attach to or start a process:
  `open of /proc/PID/as failed: Operation not permitted`, for the account's own
  processes too. No live-debugging tool (attach, breakpoints, stepping) is
  shipped. `pdebug` has no option to choose the address it listens on; with a
  TCP port it listens on every interface.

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
