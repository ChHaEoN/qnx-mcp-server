# Named target sets

A single profile (`--profile`) serves one QNX target, and the tools take no
`target` argument. A target set (`--target-set`) binds a few profiles at
startup under fixed names. Every tool call must then name one of them. The
schema advertises them as an enum, so a client cannot pass a host, port, key or
profile path, and nothing outside the set is reachable.

Status: the set loader, the per-call routing, the jump route and the Linux
refusal are covered by synthetic tests with fake backends
(`tests/test_targets.py`). A set of a QNX Hypervisor 8.0.5 host, a QNX guest
reached through the host and a Linux guest was also checked once on an AWS
Graviton bare-metal instance: the four tools passed on the host and on the guest
through the jump route. In a second run there, the four tools refused the Linux
guest with `unsupported_on_target` and the audit log showed no connection for
that run, while the QNX guest in the same set still answered. That run predates the
Linux adapter, which now runs ten tools on such a target; the adapter was
checked on a local container, not on that guest.

## File layout

See [`targets/cloud.example.yaml`](../targets/cloud.example.yaml) and the
profiles under `targets/cloud/`. Copy them to private `*.local.yaml` files
outside Git and replace every placeholder with values you verified yourself.

- `targets`: up to eight names (lowercase letters, digits and `-`), each with a
  `profile` path (relative to the set file) and an optional `jump`.
- `jump`: another bound QNX target that relays the SSH connection. It is one
  hop. The jump host's key is checked against its own `known_hosts`, then the
  guest's key against the guest profile's. Agent forwarding stays off.
- `endpoints`: owner-verified links between partitions, such as a guest-to-guest
  network. The server lists them in its instructions as configuration. They are
  never routes for a tool call and never observations.
- Each profile keeps its own `target_id`, `read_roots`, utility paths and key.
  The `target_id`s must be unique.

Unknown keys, duplicate keys, YAML aliases, a jump to an unknown target, a
two-hop jump and an endpoint to an unbound name all fail at startup.

## Evidence boundaries

Each result's envelope carries the `target_id` it was read from. Process IDs,
thread IDs and channel IDs belong to that target alone. The same PID on the
host and in a guest are different processes, and a hypervisor host's view of a
guest's `qvm` process says nothing about the guest's own threads.

A profile with `os: linux` binds a Linux partition. The tools with a Linux
adapter run there ([Linux targets](tools.md#linux-targets)); every QNX-only
tool refuses it with `unsupported_on_target` before any connection is made.

## Launch

```sh
/ABS_REPO/scripts/launch-mcp.sh --target-set /ABS_PRIVATE/cloud.local.yaml
```

`scripts/manual_target_check.py` takes `--target-set` with `--target NAME` to
check one bound target at a time. Add `--expect-refused` for an `os: linux`
target: it expects four QNX-only tools to be refused and no connection to be
opened.
