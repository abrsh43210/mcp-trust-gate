import copy
import json
import re

import anyio

from trust_gate import attest as A
from trust_gate.cli import main as cli
from trust_gate.store import Store


def report(verdict="safe", score=100):
    return {"spec": "npm:@demo/server", "package": "@demo/server", "resolved_version": "1.2.3", "tool_count": 2,
            "tools": ["a", "b"], "tool_surface_sha256": "ab" * 32, "scanned_at": "2026-12-11T00:00:00+00:00",
            "result": {"score": score, "verdict": verdict, "counts": {"critical": 0, "high": 1, "medium": 0, "low": 0}},
            "findings": [{"rule": "secret_request", "severity": "high", "tool": "a", "evidence": "SECRET-EVIDENCE-TEXT"}],
            "run": {"sandbox": "boxlite", "boxlite_version": "0.16.2", "image": "node:24-slim", "network": "registry only"},
            "behaviour": {"same_surface": True, "offline_tools": 2, "network_attempts": []}}


def private_pem(store):
    return (store.home / "keys" / A.KEY_FILE).read_text()


def test_attestation_verifies_and_contains_fields(tmp_path):
    store = Store(tmp_path)
    sid = store.save_report(report())
    doc = A.attest(store, sid)
    ok, detail = A.verify(doc)
    assert ok, detail
    b = doc["body"]
    assert b["subject"]["version"] == "1.2.3" and b["subject"]["tool_surface_sha256"] == "ab" * 32
    assert b["result"]["verdict"] == "safe" and b["findings"]["by_rule"] == {"secret_request": 1}
    assert b["sandbox"]["boxlite_version"] == "0.16.2" and b["scanner"]["name"] == "mcp-trust-gate"
    assert b["audit_head"]["seq"] >= 1 and len(b["audit_head"]["hash"]) == 64
    assert "SECRET-EVIDENCE-TEXT" not in json.dumps(doc)  # summary only, no raw evidence
    assert A.verify(doc, trusted_key=doc["publicKey"]["key"])[0]
    assert store.audit.verify()[0]


def test_tampering_fails(tmp_path):
    store = Store(tmp_path)
    doc = A.attest(store, store.save_report(report(verdict="review", score=65)))
    t = copy.deepcopy(doc); t["body"]["result"]["score"] = 100
    assert A.verify(t) == (False, "hash does not match the body (the attestation was changed)")
    t = copy.deepcopy(doc); t["body"]["result"]["score"] = 100
    t["hash"] = __import__("hashlib").sha256(A.canonical(t["body"])).hexdigest()
    assert A.verify(t)[1] == "signature does not verify"
    other = Store(tmp_path / "other")
    forged = A.sign_body(A.load_or_create_key(other), doc["body"])
    assert A.verify(forged)[0] and not A.verify(forged, trusted_key=doc["publicKey"]["key"])[0]


def test_key_created_once_and_never_output(tmp_path, capsys):
    store = Store(tmp_path)
    sid = store.save_report(report())
    k1 = A.public_key(store)
    assert A.public_key(store) == k1
    pem = private_pem(store)
    raw = re.sub(r"-----[^-]+-----|\s", "", pem)
    out_file = tmp_path / "att.json"
    assert cli(["--home", str(tmp_path), "attest", sid, "--out", str(out_file)]) == 0
    assert cli(["--home", str(tmp_path), "verify-attestation", str(out_file)]) == 0
    assert cli(["--home", str(tmp_path), "public-key"]) == 0
    assert cli(["--home", str(tmp_path), "attest", sid]) == 0
    printed = capsys.readouterr().out + out_file.read_text() + store.audit.path.read_text()
    assert raw not in printed and "PRIVATE KEY" not in printed
    tampered = json.loads(out_file.read_text()); tampered["body"]["result"]["verdict"] = "block"
    out_file.write_text(json.dumps(tampered))
    assert cli(["--home", str(tmp_path), "verify-attestation", str(out_file)]) == 2


def test_badge_colours_and_escaping(tmp_path):
    assert "#1a7f37" in A.badge_svg(100, "safe") and "100 SAFE" in A.badge_svg(100, "safe")
    assert "#9a6700" in A.badge_svg(65, "review") and "#cf222e" in A.badge_svg(0, "block")
    assert "<script" not in A.badge_svg("<script>", "block")
    path, md = A.write_badge(report(verdict="review", score=65), tmp_path / "badges", link="https://example.com/r")
    assert path.name == "demo-server.svg" and "65 REVIEW" in path.read_text() and md.startswith("[![Trust Gate automated scan: 65 REVIEW]")


def test_mcp_get_attestation_tool(tmp_path):
    from mcp.shared.memory import create_connected_server_and_client_session

    from trust_gate.server import create_server

    store = Store(tmp_path)
    sid = store.save_report(report())

    async def go():
        server = create_server(store, wellknown=object(), runner=lambda *a, **k: None)
        async with create_connected_server_and_client_session(server._mcp_server) as client:
            names = [t.name for t in (await client.list_tools()).tools]
            assert "get_attestation" in names
            r = await client.call_tool("get_attestation", {"scan_id": sid})
            return r.content[0].text

    text = anyio.run(go)
    doc = json.loads(text)
    assert A.verify(doc)[0]
    assert "PRIVATE KEY" not in text and re.sub(r"-----[^-]+-----|\s", "", private_pem(store)) not in text
