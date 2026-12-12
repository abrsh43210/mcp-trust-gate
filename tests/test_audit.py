import json

from trust_gate.audit import GENESIS, AuditLog


def test_chain_links_and_verifies(tmp_path):
    log = AuditLog(tmp_path / "audit.jsonl")
    a = log.append("scan", {"spec": "npm:x", "verdict": "safe"})
    b = log.append("approve", {"spec": "npm:x", "by": "tester"})
    assert a["prev_hash"] == GENESIS and b["prev_hash"] == a["hash"] and b["seq"] == 2
    assert log.verify() == (True, None, "2 record(s) verified")


def test_tampering_is_detected(tmp_path):
    path = tmp_path / "audit.jsonl"
    log = AuditLog(path)
    log.append("scan", {"verdict": "block"})
    log.append("scan", {"verdict": "safe"})
    lines = path.read_text().splitlines()
    rec = json.loads(lines[0])
    rec["data"]["verdict"] = "safe"
    lines[0] = json.dumps(rec)
    path.write_text("\n".join(lines) + "\n")
    ok, line, why = log.verify()
    assert not ok and line == 1 and "hash" in why


def test_deleted_line_is_detected(tmp_path):
    path = tmp_path / "audit.jsonl"
    log = AuditLog(path)
    for i in range(3):
        log.append("scan", {"i": i})
    lines = path.read_text().splitlines()
    path.write_text("\n".join([lines[0], lines[2]]) + "\n")
    ok, line, _ = log.verify()
    assert not ok and line == 2


def test_empty_log_verifies(tmp_path):
    assert AuditLog(tmp_path / "none.jsonl").verify()[0]
