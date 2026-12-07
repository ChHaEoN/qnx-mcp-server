# Tool reference

Every tool runs only fixed commands that the server builds. A client never
sends a shell string, a flag or a path to run. The only value that reaches a
target command line is a process ID, checked as an integer. Every call is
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
