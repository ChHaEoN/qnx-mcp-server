# Security model

Use this tool on a trusted development target with a dedicated unprivileged
SSH account. The owner controls the profile, key, known hosts and read roots.
The server uses only stdio and a fixed set of QNX query templates. It binds one
target at startup; tool arguments cannot pick a different endpoint or add
command flags. Filter arguments are applied on the host.

- **Consent:** configure the client to ask before every tool call. Verify this
  in the actual harness and disable persistent auto-approval. The server
  cannot verify that the client displayed an approval prompt. A client refusal
  that never reaches the server exists only in the client's history.
- **Target data:** file names, log messages and file contents may contain
  instructions intended to mislead an agent. Treat them as evidence only.
  The server escapes terminal controls; it cannot keep a model from being
  persuaded by malicious text. Returned contents may reach a model provider.
- **File reads:** allow-listed POSIX roots, component-wise SFTP `lstat` and
  `realpath` containment checks, bounded UTF-8 reads and bounded directory
  listings. Reject traversal, symlinks, special files, `/dev` and `/proc`.
  A listing of a root or of a directory inside it reveals entry names, types
  and file sizes; symlinks appear as entries and are never followed. Check/open
  is not atomic: symlink and replacement races remain possible. Keep roots
  narrow and free of untrusted concurrent writers and secrets, including files
  whose names alone are sensitive.
- **Commands:** each tool runs fixed argv built by the server. The only client
  values placed on a target command line are integers (a process ID; for the
  control tier also a thread ID, priority or run mask), each range-checked, and
  members of fixed lists (signal, scheduling policy). On a Linux target the
  only commands are `uname -srm` and `journalctl -o json` with fixed arguments;
  everything else is read from `/proc` and `/sys` over SFTP, process
  environments never. QNX-only tools refuse a Linux target before connecting.
- **Host tools:** `thread_locations`, `analyze_core` and `snapshot_backtrace`
  run the owner-configured `addr2line` or gdb without a shell, with a minimal
  environment and a fixed command list. gdb reads a core copied from the
  target, which is untrusted input to gdb; the copy lives in a private temp
  directory and is deleted after. Only base names of target-reported modules
  are looked up, inside the configured symbols directories.
- **Investigation tools:** `capture_snapshot`, `compare_snapshots`,
  `analyze_waits`, `query_events`, `compare_artifacts` and
  `core_frame_variables` are read-only. Snapshots and cut results are kept in
  server memory, bounded in count and size, bound to their target, and served
  back only as `runtimelens://` resources over the same stdio session; they hold
  target text, so treat them like any result. `query_events` filters on the
  host: search text never reaches the target. `compare_artifacts` reads a target
  file under the read roots with the same checks as `read_file`, up to a size
  limit, and a host file only by base name inside the symbols directories.
  `core_frame_variables` runs host gdb on a copied core with the same flags as
  `analyze_core`; argument and local values from process memory can hold
  secrets.
- **Side effects:** `snapshot_backtrace` is off unless the profile sets
  `allow_snapshots`. It pauses the process while dumper writes a core, and the
  core, which can hold secrets from process memory, stays in `snapshot_dir`.
- **Audit:** local protected JSONL, default
  `$XDG_STATE_HOME/qnx-mcp/audit.jsonl` or
  `~/.local/state/qnx-mcp/audit.jsonl`. The server records dispatched calls,
  validation/denials, the verified host fingerprint, command/read metadata and
  results. String arguments are hashed. Bodies and key material are excluded.
  Audit failure disables reads. There is no rotation; monitor file growth.
  Use a private directory on the Linux filesystem.

- **Control tier:** off unless a target profile sets `control.enabled`; the
  tools are not listed for a server with no such target, and other targets
  refuse them with `disabled_on_target`. `set_thread_priority`,
  `set_thread_runmask` and `signal_process` act only on a process whose
  executable base name is in `control.processes`, looked up with `pidin` on
  every call right before the command. A PID reused between that lookup and the
  command is not detected. Their command lines carry only integers and members
  of fixed lists. `run_action` runs a command the owner wrote in the profile,
  exactly as written; the client only names it, so the owner is responsible for
  what each action does. Annotations say `readOnlyHint: false`, and
  `destructiveHint: true` for `signal_process` and `run_action`. A root login is
  refused unless the profile sets `lab_privileged: true` with the control tier
  enabled; that is for lab targets only, and every tool on such a target runs
  with root's view and rights.
- **Control side effects:** a lower priority or a narrow run mask can starve
  the process; SIGSTOP holds it, and the threads that wait on it, until
  SIGCONT; TERM, KILL, INT and HUP can end it; an action can do anything its
  command does. Changes last until the process changes them back or ends. Each
  result lists its side effects and reads back what the account can see;
  `applied: false` or `null` means the change was not confirmed.
- **Live debugging:** not shipped. On the validated guest the non-root
  account's `pdebug` could not attach to or start any process. `pdebug` also
  has no option to choose its listen address: with a TCP port it listens on
  every interface of the target, unauthenticated, while it runs. A future
  debugger tier would have to start it only for the length of a session and
  reach it through an SSH forward.

This server is not an OS sandbox. It does not constrain an agent with
independent shell or SSH access, a hostile target administrator, or a
compromised host. Without the opt-in snapshot core file and control tier, the
MCP server exposes no mutation. Future mutation
previews and confirmation are deferred; SQLite approvals, expiry, single-use
grants and a separate terminal approver are planned hardening, not shipped.
