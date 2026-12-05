"""Wait analysis for a request that leaves the account's view (synthetic records only).

The bridge waits on a network manager owned by another user, as in the
cross-partition sample. Nothing beyond that process can be observed, so the
analysis must stop there and say so rather than invent a remote peer.
"""

from pathlib import Path

from qnx_mcp.parsers import parse_processes
from qnx_mcp.waits import analyze_waits

FIXTURE = Path(__file__).parent / "fixtures/synthetic/pidin_partition.txt"


def analysis():
    processes, notes = parse_processes(FIXTURE.read_text(encoding="utf-8"))
    assert not notes
    visible = {(p.pid, t.tid) for p in processes for t in p.threads}
    return analyze_waits(processes, visible)


def test_request_chain_stops_at_the_hidden_network_manager():
    result = analysis()
    edges = {(e.source.pid, e.source.tid): e for e in result.edges}
    assert (edges[(630, 1)].relation, edges[(630, 1)].target_pid) == ("reply", 620)
    assert edges[(630, 1)].candidates == [1]
    assert (edges[(620, 1)].relation, edges[(620, 1)].target_pid) == ("reply", 99)
    assert edges[(620, 1)].candidates == []
    hidden = [e for e in result.ends if e.kind == "not_visible"]
    # The network manager ranks first: the service and the bridge both lead to it,
    # and nothing names a peer beyond it. The launcher's own wait is a separate end.
    assert [(e.thread.pid, e.dependents) for e in hidden] == [(99, 2), (1, 1)]
    assert any("not visible" in note for note in result.limitations)


def test_heartbeat_is_not_a_blocked_thread_and_no_cycle_is_claimed():
    result = analysis()
    assert all((e.source.pid, e.source.tid) != (630, 2) for e in result.edges)
    assert result.cycles == []
