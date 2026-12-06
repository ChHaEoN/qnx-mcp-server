# Roadmap

## v0.1.0

- Four read-only MCP tools: `system_info`, `list_processes`, `read_system_log`
  and `read_file`.
- One startup-bound SSH/SFTP profile, validated on a local QNX 8.0 QEMU x86_64
  guest.
- An original IPC deadlock demo: A REPLY-blocked on B and B SEND-blocked on A,
  beside an idle receiver.
- Linux CI with hand-written synthetic fixtures and a fake SSH/SFTP backend.

## Since v0.1.0

- `list_processes` adds `wait_analysis`, which follows waits across visible
  processes and ranks untimed waits first.
- An original instrument-cluster sample: a failed radar freezes the cluster
  because fusion holds a lock across an unbounded `MsgSend`.
- Second validated target: aarch64 QEMU virt.

## Two-guest scenario (checked once on a hypervisor)

- QNX Hypervisor 8.0.5 on an AArch64 host, with QNX and Linux guests: run once on
  an AWS Graviton bare-metal instance.
- The cross-partition sample spans both guests: a QNX service waits on a request
  the Linux guest never answers, while a heartbeat stays alive
  ([partition_hang](examples/partition_hang/README.md)).
- Named target sets bound at startup, so the four tools can read the hypervisor
  host and the QNX guest ([target sets](docs/target-sets.md)); checked on that
  host and guest through a fixed SSH jump route. Optional Linux process and log
  reads are not built.
- Diagnosis stays read-only; the developer applies and reruns the fix manually.

## Out of scope

Tools that write, build, deploy, run, stop or repair anything on a target.
