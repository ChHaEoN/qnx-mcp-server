# RuntimeLens

RuntimeLens (`qnx-mcp-server`) is an MCP server for diagnosing a QNX 8.0 target from a Linux development host.
It is read-only unless a target profile enables the control tier. The local
demo reproduces a real synchronous IPC deadlock in two original C programs and
shows the wait cycle from structured QNX evidence.

## Why QNX

On QNX, a thread that sends a message can wait for a receiver (**SEND**) or for a
reply after the receiver accepted the message (**REPLY**). A thread in
**RECEIVE** can simply be an idle server. A generic process list cannot tell you
which IPC peer or channel is involved. This server reports those details from
`pidin` and leaves unknown fields empty, so an assistant can distinguish an idle
receiver from a real dependency cycle. [QNX message passing](https://www.qnx.com/developers/docs/8.0/com.qnx.doc.neutrino.lib_ref/topic/m/msgsend.html)

```text
MCP client ── stdio ── Linux / WSL2 qnx-mcp ── verified SSH/SFTP ── QNX 8.0
```

Validated: **x86_64 QEMU** and **aarch64 QEMU (virt)**. Both guests run on one
**Ubuntu 24.04 WSL2** host with **Python 3.12** and the Linux **QNX SDP 8.0
series with 8.0.5 components**; the demos build with `qcc -Vgcc_ntox86_64` or
`-Vgcc_ntoaarch64le`. The MCP process itself needs no SDK, compiler, AWS
credentials, or application-side LLM key.

## Install and connect

1. Obtain your own [QNX Everywhere SDK and license](https://www.qnx.com/products/everywhere/).
   Build and boot a private guest using [the x86_64 setup](docs/qemu.md) or
   [the aarch64 setup](docs/qemu-aarch64.md).
2. Inside Linux, install project dependencies with [uv](https://docs.astral.sh/uv/getting-started/installation/):

   ```sh
   uv sync --locked
   ```

   Alternatively, use `python3 -m venv .venv` and
   `.venv/bin/python -m pip install -e .` if your Linux Python provides pip.
3. Copy [targets/qemu.yaml](targets/qemu.yaml) or
   [targets/qemu-aarch64.yaml](targets/qemu-aarch64.yaml) to a **private file outside
   the repo**. Set its SSH key, verified `known_hosts` and narrow `read_roots`.
   Relative host file paths are resolved against the profile's directory.
4. Configure your client using [Claude Desktop / VS Code instructions](docs/clients.md).
   The launcher command for Linux is:

   ```sh
   /bin/sh /absolute/repo/scripts/launch-mcp.sh --profile /absolute/private/qemu.local.yaml
   ```

The server waits for MCP on stdin. It does not listen on a network port. With no
`--profile`, it uses the loopback x86_64 QEMU defaults shown in the sample YAML.
An owner-selected YAML can point at another QNX 8.0 target without code changes,
but only the two local QEMU guests are validated. Real ARM hardware, other BSPs
and big-endian targets are not.

## Tools

| Tool | What it shows |
| --- | --- |
| `system_info` | QNX release, CPU, memory, and which utilities the target has. |
| `list_processes` | Threads, states and IPC waits, with a wait-for analysis. Several samples show which waits stay stuck. |
| `process_detail` | One process: arguments, threads and open connections. Never its environment. |
| `cpu_usage` | CPU share per process and thread over 1-5 s. Shows hogs and starved READY threads. |
| `memory_usage` | Free and total memory, and code, data and stack per process. |
| `network_status` | Interfaces, routes and sockets. |
| `list_mounts` | Mounted filesystems, their usage, and the names under `/dev`. |
| `list_core_dumps` | Core files in the dump directory, with size and time. |
| `read_system_log` | A bounded, filtered `slog2info` snapshot. |
| `read_file` | A text page or a directory listing under an approved root. |
| `thread_locations` | Where each thread stands now, as function and source line if symbols are configured. |
| `analyze_core` | Per-thread backtraces from a core file, read by host gdb. Needs gdb in the profile. |
| `core_frame_variables` | One frame's arguments and locals from a core file, read by host gdb. |
| `snapshot_backtrace` | Off by default. Pauses one process to take a core, then backtraces it. Leaves the core file on the target. |

To follow a problem over time:

| Tool | What it shows |
| --- | --- |
| `capture_snapshot` | Threads, CPU time and log counts of chosen processes, kept in server memory. |
| `compare_snapshots` | What changed between snapshots: CPU time, states and log codes. |
| `analyze_waits` | Who waits on whom. Each hop says whether pidin reported it or it is inferred. |
| `query_events` | Several log buffer sets in time order, searched on the host, with paging. |
| `compare_artifacts` | Whether a binary on the target matches the one you built: hash, build ID and libraries. |

Large results are kept as `runtimelens://` resources to read page by page.
`missing` says what a result could not see and why.

A Linux target (`os: linux` in its profile) runs `system_info`, `list_processes`,
`process_detail`, `network_status`, `read_file`, `read_system_log`, `query_events`,
`capture_snapshot`, `compare_snapshots` and `analyze_waits`, read from `/proc`, `/sys`
and journald. Linux names no IPC peer, so its wait edges are at most possible. Other
tools refuse a Linux target. See [Linux targets](docs/tools.md#linux-targets).

The control tier changes the target. It is off unless a target profile enables it.
It acts only on processes the profile lists.

| Tool | What it does |
| --- | --- |
| `set_thread_priority` | Sets a thread's priority and policy with `slay`, then reads them back. |
| `set_thread_runmask` | Sets a thread's CPU run mask with `slay`, and reads it back where the account can. |
| `signal_process` | Sends one signal from a fixed list, such as STOP or TERM. Says whether the process still exists. |
| `run_action` | Runs one command the profile defines, such as a service restart. |

[Tool reference](docs/tools.md) lists the exact target commands, the profile
fields for symbols, snapshots and control, and what the validated guest did not
allow. On that guest the non-root account could signal its own processes, but
`slay` changed nothing.

Every successful response includes a target ID, observation time, status,
warnings, a truncation flag and a list of missing information. `partial` means some evidence is unavailable or
clipped; a QNX query can return exit code zero and still have permission denials.
The parser uses the real-target-verified `%80B` width. Cross-UID visibility is restricted, and the
process list is not an atomic or system-wide snapshot. [QNX pidin reference](https://www.qnx.com/developers/docs/8.0/com.qnx.doc.neutrino.utilities/topic/p/pidin.html)

## Reproduce the diagnosis

Follow the [deadlock demo](examples/deadlock_demo/README.md) to build and stage
the two programs manually. Read-only MCP calls show **A REPLY → B** and
**B SEND → A**, plus a normal RECEIVE thread on an unrelated channel. The
assistant can connect those observations to the callback-before-reply line in
the source. A manual `--fixed` rerun shows that reply-before-callback completes
the request.

Illustrative, from the synthetic fixture: trimmed `list_processes` data for
[pidin.txt](tests/fixtures/synthetic/pidin.txt), with A as PID 701 and B as PID 804.

```json
{"processes": [
  {"pid": 701, "threads": [
    {"tid": 1, "state": "REPLY", "blocked_on": {"peer_pid": 804, "peer_tid": null, "channel_id": 3}},
    {"tid": 2, "state": "RECEIVE", "blocked_on": {"channel_id": 6}}]},
  {"pid": 804, "threads": [
    {"tid": 1, "state": "SEND", "blocked_on": {"peer_pid": 701, "peer_tid": null, "channel_id": 2}}]}]}
```

A's thread 1 waits for B's reply; B's thread 1 waits for A to receive on channel 2.
A's thread 2 is idle on channel 6, and `peer_tid` stays null because `pidin` gives only the PID.

The [instrument-cluster freeze](examples/cluster_freeze/README.md) simulates a
cockpit whose radar fault freezes the whole cluster.
The [cluster-freeze codelab](docs/tutorial-cluster-freeze.md) walks through it step by step, from a fresh SDP to a diagnosis in an MCP client.

[Manual verification](docs/manual-testing.md) describes the tested QEMU paths
and the separate SDK-free checks. [Demo storyboard](docs/demo.md) is a recording
script; no demo video is bundled. <!-- TODO: replace with the video link once the video is public. -->

## Safety

The server binds one trusted profile at startup. It accepts no arbitrary host,
shell command, target write, execution, delete or cloud action. Two exceptions
must be enabled in the profile. `snapshot_backtrace` pauses the process and
writes a core file on the target. The control tier changes priorities, run masks
and process state, and runs commands the profile itself defines. It verifies SSH
host keys, uses a non-root account, bounds reads, checks path components and
writes a private audit log. Configure the client to ask before every call:
Claude Desktop needs **Manual** permission mode and VS Code needs the workspace
policy in [client setup](docs/clients.md). Annotations describe intent and do
not enforce consent. Target text can contain
prompt injection and must be treated as data. See [SECURITY.md](SECURITY.md) for
the trust boundary, path race limitation and planned hardening.

## Development

```sh
uv sync --locked
uv run --frozen ruff check .
uv run --frozen ruff format --check .
uv run --frozen pytest
uv build --wheel --no-sources
```

Public CI uses Linux and hand-written synthetic fixtures with a fake SSH/SFTP
backend. It does not use QNX, credentials or target captures. Real target
validation is a separate opt-in check. [ROADMAP.md](ROADMAP.md) lists what this
release covers and the planned two-guest scenario.

Original code is [MIT licensed](LICENSE). QNX software, images, SDK files,
vendor samples and target captures are not distributed. Obtain vendor
components under their own terms. The demo presents functional behavior.
