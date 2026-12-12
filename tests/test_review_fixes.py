"""Regression tests for the pre-submission review: approval binding, ERROR verdicts, CLI confirmation,
agent-side input limits and audit-log robustness."""
import io
import json
import multiprocessing as mp

import pytest

from trust_gate.audit import AuditLog
from trust_gate.cli import confirm_human, main as cli
from trust_gate.sandbox import PackageSpec
from trust_gate.scan import scan_one
from trust_gate.store import GateError, Store, install_config

from test_server import FakeTTY, FakeWellknown, call, make

TOOLS = [{"name": "read", "description": "Reads a file.", "inputSchema": {"type": "object"}}]


def runner_for(version="1.0.0", tools=TOOLS, ok=True):
    def run(spec):
        return {"sandbox": "fake", "network": "fake", "resolved_version": version,
                "probe": {"ok": ok, "tools": tools if ok else [], "error": None if ok else "install failed"}}
    return run


def approved(store, spec, monkeypatch=None, **kw):
    rep = scan_one(spec, None, runner=runner_for(**kw))
    sid = store.save_report(rep)
    store.decide(sid, "approve", "tester", "test")
    return rep


def test_approval_bound_to_server_arguments(tmp_path):
    store = Store(tmp_path)
    approved(store, "npm:fs-server#/tmp/safe")
    wider = scan_one("npm:fs-server#/,--allow-write", None, runner=runner_for())
    ok, why = store.approval_status(wider)
    assert not ok and "differs" in why
    same = scan_one("npm:fs-server#/tmp/safe", None, runner=runner_for())
    assert store.approval_status(same)[0]


def test_approval_not_shared_across_registries(tmp_path):
    store = Store(tmp_path)
    approved(store, "npm:fs-server")
    other = scan_one("pypi:fs-server", None, runner=runner_for())
    ok, why = store.approval_status(other)
    assert not ok and "no human approval" in why


def test_failed_scan_is_error_and_unapprovable(tmp_path):
    store = Store(tmp_path)
    rep = scan_one("npm:left-pad", None, runner=runner_for(ok=False, version=None))
    assert rep["result"]["verdict"] == "error" and rep["result"]["score"] == 0
    sid = store.save_report(rep)
    with pytest.raises(GateError, match="ERROR"):
        store.decide(sid, "approve", "tester", "test")
    with pytest.raises(GateError, match="version"):
        install_config(rep)
    raised = scan_one("npm:left-pad", None, runner=lambda spec: (_ for _ in ()).throw(RuntimeError("no KVM")))
    assert raised["result"]["verdict"] == "error"


def test_request_connection_refuses_error_verdict(tmp_path):
    store, runner, srv = make(tmp_path)
    runner.tools["npm:broken"] = []
    scan = call(srv, "scan_server", {"target": "npm:broken"})
    assert scan["verdict"] == "error"
    out = call(srv, "request_connection", {"scan_id": scan["scan_id"]})
    assert out["status"] == "refused" and store.list_pending() == []


def test_cli_approve_needs_a_person(tmp_path, monkeypatch):
    store = Store(tmp_path)
    rep = scan_one("npm:good-server", None, runner=runner_for())
    sid = store.save_report(rep)
    monkeypatch.setattr("sys.stdin", io.StringIO("good-server\n"))  # piped input, as an agent's shell tool would
    assert cli(["--home", str(tmp_path), "approve", sid]) == 1
    assert store.get_approval(rep) is None
    monkeypatch.setattr("sys.stdin", FakeTTY("something-else"))
    assert cli(["--home", str(tmp_path), "approve", sid]) == 1
    monkeypatch.setattr("sys.stdin", FakeTTY("good-server"))
    assert cli(["--home", str(tmp_path), "approve", sid]) == 0
    assert store.get_approval(rep)["decision"] == "approve"
    assert confirm_human(rep, stdin=FakeTTY("good-server"), out=io.StringIO())


def test_agent_cannot_scan_local_folders_or_inject_options(tmp_path):
    _, _, srv = make(tmp_path)
    assert "CLI" in call(srv, "scan_server", {"target": "dir:/home/u/project#.env"})["error"]
    out = call(srv, "scan_server", {"target": "npm:--registry=https://evil.example/"})
    assert "not a valid npm package name" in out["error"]


@pytest.mark.parametrize("bad", ["npm:--registry=x", "npm:-y", "npm:pkg name", "pypi:-e", "pypi:a;rm", "npm:https://x"])
def test_package_names_validated(bad):
    with pytest.raises(ValueError):
        PackageSpec.parse(bad)


@pytest.mark.parametrize("good", ["npm:@modelcontextprotocol/server-memory", "npm:left-pad@1.3.0", "pypi:mcp-server-fetch==1.0",
                                  "@scope/pkg", "server-x"])
def test_valid_package_names_accepted(good):
    PackageSpec.parse(good)


def _writer(path, n, tag):
    log = AuditLog(path)
    for i in range(n):
        log.append("t", {"w": tag, "i": i})


def test_audit_concurrent_appends_keep_chain(tmp_path):
    path = tmp_path / "audit.jsonl"
    procs = [mp.Process(target=_writer, args=(path, 30, t)) for t in range(3)]
    for p in procs:
        p.start()
    for p in procs:
        p.join()
    ok, bad, why = AuditLog(path).verify()
    assert ok, (bad, why)
    assert why.startswith("90 ")


def test_audit_torn_last_line_does_not_break_appends(tmp_path):
    log = AuditLog(tmp_path / "audit.jsonl")
    log.append("a", {})
    with log.path.open("a", encoding="utf-8") as f:
        f.write('{"seq": 2, "trunc')  # crash mid-write
    rec = log.append("b", {})
    assert rec["seq"] == 2
    lines = log.path.read_text(encoding="utf-8").splitlines()
    assert json.loads(lines[-1])["event"] == "b"
    assert log.verify()[0] is False  # the torn line is still reported
