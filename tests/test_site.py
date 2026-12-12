import json

from trust_gate.audit import AuditLog
from trust_gate.cli import main as cli


def test_site_escapes_untrusted_text_and_shows_chain(tmp_path):
    d = tmp_path / "reports-ci"
    d.mkdir()
    rep = {"spec": "npm:evil", "package": "evil<script>alert(1)</script>", "resolved_version": "1.0", "tool_count": 1,
           "tools": ["x"], "result": {"score": 0, "verdict": "block"},
           "findings": [{"rule": "hidden_instruction", "severity": "critical", "tool": "x", "evidence": "<img src=x onerror=alert(1)>"}],
           "run": {"sandbox": "boxlite", "network": "disabled"}}
    (d / "evil.json").write_text(json.dumps(rep))
    AuditLog(d / "audit.jsonl").append("scan", {"verdict": "block"})
    out = tmp_path / "site" / "index.html"
    assert cli(["report-site", str(d), "--out", str(out)]) == 0
    page = out.read_text(encoding="utf-8")
    assert "<script>" not in page and "<img src=x" not in page and "&lt;img src=x onerror=alert(1)&gt;" in page
    assert "&lt;script&gt;" in page and "verified" in page and "How approval works" in page
    assert "http" not in page.split("<body>")[0]  # no external assets in <head>
