"""Opt-in, read-only stdio smoke test. It assumes the developer staged a text file.

With --expect-refused it checks instead that a bound Linux target refuses four QNX-only
tools with unsupported_on_target and that no connection is opened during the run."""

import argparse
import asyncio
import json
import sys
from pathlib import Path

from mcp import Client, StdioServerParameters

TOOLS = {"system_info", "list_processes", "read_system_log", "read_file"}


async def smoke(client: Client, args: argparse.Namespace) -> None:
    async def call(name: str, arguments: dict) -> dict:
        if args.target:
            arguments = {**arguments, "target": args.target}
        result = await client.call_tool(name, arguments)
        if result.is_error:
            code = (result.structured_content or {}).get("code", "tool_error")
            raise RuntimeError(f"{name}: {code}")
        print(f"PASS {name} ({result.structured_content['status']})")
        return result.structured_content["data"]

    system = await call("system_info", {})
    if system["os"] not in ("QNX", "Linux") or not system["capabilities"]["sftp"]:
        raise RuntimeError("Expected QNX or Linux and working SFTP")
    process_args = {"limit": 200}
    if args.process_name:
        process_args["name"] = args.process_name
    processes = await call("list_processes", process_args)
    if not processes["returned_threads"]:
        raise RuntimeError("Expected at least one visible thread")
    if args.expect_wait_states:
        observed = {
            thread["state"]
            for p in processes["processes"]
            for thread in p["threads"]
            if thread["blocked_on"]["availability"] == "observed"
        }
        if not {"SEND", "REPLY", "RECEIVE"} <= observed:
            raise RuntimeError("Expected observable SEND, REPLY and RECEIVE states")
    if args.expect_end_in:
        waits = processes["wait_analysis"]
        top = waits["ends"][0] if waits["ends"] else None
        if (
            top is None
            or top["kind"] != "untimed_wait"
            or args.expect_end_in not in (top["executable"] or "")
        ):
            raise RuntimeError("Expected the top-ranked wait end in the named process")
        print(
            f"PASS wait analysis ({waits['blocked_threads']} blocked threads; top end "
            f"{top['state']} with {top['dependents']} dependents)"
        )
    log_args = {"limit": 10}
    if args.buffer_set:
        log_args["buffer_set"] = args.buffer_set
    log = await call("read_system_log", log_args)
    if not log["entries"] and system["os"] == "QNX":
        raise RuntimeError("Expected at least one readable slog2 record")
    data = await call("read_file", {"path": args.file, "max_bytes": 4096})
    if args.contains and args.contains not in data["content"]:
        raise RuntimeError("Staged test marker was not present")
    denied_args = {"path": "/proc/boot/procnto"}
    if args.target:
        denied_args["target"] = args.target
    denied = await client.call_tool("read_file", denied_args)
    if not denied.is_error or (denied.structured_content or {}).get("code") != "path_denied":
        raise RuntimeError("Expected the out-of-root read to be denied")
    print("PASS path denial")


async def refused(client: Client, target: str) -> None:
    for name, arguments in (
        ("cpu_usage", {}),
        ("memory_usage", {}),
        ("list_mounts", {}),
        ("thread_locations", {"pid": 1}),
    ):
        result = await client.call_tool(name, {**arguments, "target": target})
        code = (result.structured_content or {}).get("code")
        if not result.is_error or code != "unsupported_on_target":
            raise RuntimeError(f"{name}: expected unsupported_on_target, got {code}")
        print(f"PASS {name} refused (unsupported_on_target)")


async def verify(args: argparse.Namespace) -> None:
    params = StdioServerParameters(
        command=sys.executable,
        args=[
            "-m",
            "qnx_mcp.server",
            *(
                ("--target-set", str(args.target_set.resolve()))
                if args.target_set
                else ("--profile", str(args.profile.resolve()))
            ),
            "--audit-log",
            str(args.audit_log.resolve()),
        ],
    )
    audit_start = args.audit_log.stat().st_size if args.audit_log.exists() else 0
    async with Client(params, read_timeout_seconds=20) as client:
        tools = (await client.list_tools()).tools
        if not TOOLS <= {tool.name for tool in tools}:
            raise RuntimeError("Unexpected tool list")
        if args.expect_refused:
            await refused(client, args.target)
        else:
            await smoke(client, args)
    if args.expect_refused:
        events = []
        if args.audit_log.exists():
            with args.audit_log.open("rb") as audit:
                audit.seek(audit_start)
                events = [json.loads(line) for line in audit.read().splitlines() if line.strip()]
        if any(event.get("event") == "connected" for event in events):
            raise RuntimeError("A connection was opened during the refusal check")
        print(f"PASS no connection opened ({len(events)} audit events in this run)")


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    bound = parser.add_mutually_exclusive_group(required=True)
    bound.add_argument("--profile", type=Path)
    bound.add_argument("--target-set", type=Path, help="Named target set; needs --target")
    parser.add_argument("--target", help="Bound target name to check, with --target-set")
    parser.add_argument("--audit-log", required=True, type=Path)
    parser.add_argument("--file", help="Approved text file on the target (unless refusing)")
    parser.add_argument("--contains", help="Optional original marker expected in that file")
    parser.add_argument("--process-name", help="Optional executable substring")
    parser.add_argument("--buffer-set", help="Optional slog2 buffer-set name")
    parser.add_argument("--expect-wait-states", action="store_true")
    parser.add_argument(
        "--expect-end-in", help="Executable substring expected for the top-ranked wait end"
    )
    parser.add_argument(
        "--expect-refused",
        action="store_true",
        help="Expect a Linux target to refuse four QNX-only tools without connecting",
    )
    args = parser.parse_args()
    if bool(args.target_set) != bool(args.target):
        parser.error("--target-set and --target go together")
    if args.expect_refused and not args.target:
        parser.error("--expect-refused needs --target-set and --target")
    if not args.expect_refused and not args.file:
        parser.error("--file is required")
    asyncio.run(verify(args))


if __name__ == "__main__":
    main()
