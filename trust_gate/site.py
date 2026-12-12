"""Build a single-file static report site (docs/index.html) from scan report folders.

Everything in a report that came from a scanned server or from Wellknown is untrusted text,
so all of it is HTML-escaped. The page loads nothing from outside (no scripts, fonts or images).
"""
from __future__ import annotations

import html
import json
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from .audit import AuditLog

VERDICT_COLOR = {"safe": "#1a7f37", "review": "#9a6700", "block": "#cf222e"}
SEV_COLOR = {"critical": "#cf222e", "high": "#bc4c00", "medium": "#9a6700", "low": "#57606a"}

CSS = """
*{box-sizing:border-box}body{margin:0;font:15px/1.5 -apple-system,Segoe UI,Roboto,Helvetica,Arial,sans-serif;color:#1f2328;background:#f6f8fa}
main{max-width:1040px;margin:0 auto;padding:32px 20px 64px}h1{font-size:30px;margin:0 0 4px}h2{font-size:20px;margin:36px 0 12px}
.sub{color:#59636e;margin:0 0 20px}.stats{display:flex;gap:12px;flex-wrap:wrap}.stat{background:#fff;border:1px solid #d1d9e0;border-radius:10px;padding:12px 16px;min-width:130px}
.stat b{display:block;font-size:22px}.flow{display:flex;flex-wrap:wrap;gap:8px;align-items:center;background:#fff;border:1px solid #d1d9e0;border-radius:10px;padding:16px}
.step{background:#f6f8fa;border:1px solid #d1d9e0;border-radius:8px;padding:8px 12px;font-size:14px}.step.h{background:#ddf4ff;border-color:#54aeff;font-weight:600}
.arrow{color:#59636e}.note{color:#59636e;font-size:13px;margin-top:8px}
.card{background:#fff;border:1px solid #d1d9e0;border-radius:10px;padding:16px 18px;margin:12px 0}
.top{display:flex;justify-content:space-between;gap:12px;align-items:flex-start;flex-wrap:wrap}.name{font-weight:600;font-size:16px;word-break:break-all}
.meta{color:#59636e;font-size:13px}.badge{color:#fff;border-radius:999px;padding:3px 12px;font-weight:600;font-size:13px;text-transform:uppercase}
.score{display:flex;align-items:center;gap:8px;font-size:13px;color:#59636e}.bar{width:120px;height:8px;background:#eaeef2;border-radius:4px;overflow:hidden}.bar i{display:block;height:100%}
table{width:100%;border-collapse:collapse;margin-top:10px;font-size:13px}th,td{text-align:left;padding:6px 8px;border-top:1px solid #eaeef2;vertical-align:top}
th{color:#59636e;font-weight:600}code,.ev{font-family:ui-monospace,SFMono-Regular,Consolas,monospace;font-size:12px}.ev{word-break:break-word;color:#424a53}
.sev{font-weight:600}.ok{color:#1a7f37;font-weight:600}.bad{color:#cf222e;font-weight:600}.tools{color:#59636e;font-size:13px;margin-top:6px;word-break:break-word}
.src{display:inline-block;background:#eaeef2;border-radius:6px;padding:0 6px;font-size:12px;margin-left:6px}
footer{margin-top:40px;color:#59636e;font-size:13px}
"""


def e(x: Any) -> str:
    return html.escape("" if x is None else str(x))


def load_dir(d: Path) -> dict[str, Any]:
    reports = []
    for p in sorted(d.glob("*.json")):
        if p.name == "summary.json":
            continue
        try:
            r = json.loads(p.read_text(encoding="utf-8"))
        except ValueError:
            continue
        if "result" in r:
            reports.append(r)
    audit = AuditLog(d / "audit.jsonl")
    ok, bad, detail = audit.verify()
    return {"name": d.name, "reports": reports, "audit": {"present": audit.path.exists(), "ok": ok, "bad": bad, "detail": detail}}


def _badge_uri(res: dict[str, Any]) -> str:
    import base64

    from .attest import badge_svg

    return "data:image/svg+xml;base64," + base64.b64encode(badge_svg(res.get("score"), res.get("verdict")).encode()).decode()


def card(r: dict[str, Any], source: str) -> str:
    res = r.get("result") or {}
    verdict = res.get("verdict", "?")
    color = VERDICT_COLOR.get(verdict, "#57606a")
    run = r.get("run") or {}
    beh = r.get("behaviour")
    wk = r.get("wellknown") or {}
    rows = "".join(
        f"<tr><td class='sev' style='color:{SEV_COLOR.get(f['severity'], '#57606a')}'>{e(f['severity'])}</td>"
        f"<td><code>{e(f['rule'])}</code></td><td><code>{e(f.get('tool'))}</code></td><td class='ev'>{e(f['evidence'])}</td></tr>"
        for f in r.get("findings") or []
    )
    findings = (f"<table><tr><th>Severity</th><th>Rule</th><th>Tool</th><th>Evidence</th></tr>{rows}</table>"
                if rows else "<div class='meta' style='margin-top:8px'>No findings.</div>")
    lines = [f"Sandbox: {e(run.get('sandbox'))}", f"Network: {e(run.get('network'))}"]
    if beh:
        same = "same tools" if beh.get("same_surface") else "DIFFERENT tools"
        lines.append(f"Offline re-run: {e(beh.get('offline_tools'))} tools, {same} as the networked run"
                     + (f", {len(beh.get('network_attempts') or [])} outbound attempt(s)" if beh.get("network_attempts") else ", no outbound attempts seen"))
    if wk.get("found"):
        lines.append(f"Wellknown: <code>{e(wk.get('handle'))}</code> (status {e(wk.get('status'))})")
    elif wk:
        lines.append("Wellknown: no matching record")
    return f"""
<div class="card">
  <div class="top">
    <div><div class="name">{e(r.get('package') or r.get('spec'))}<span class="src">{e(source)}</span></div>
      <div class="meta">version {e(r.get('resolved_version') or '?')} &middot; {e(r.get('tool_count'))} tools &middot; scanned {e(r.get('scanned_at'))}</div></div>
    <div style="text-align:right"><img alt="Trust Gate badge: {e(res.get('score'))} {e(verdict)}" style="vertical-align:middle;margin-right:8px" src="{_badge_uri(res)}"><span class="badge" style="background:{color}">{e(verdict)}</span>
      <div class="score" style="margin-top:6px">score {e(res.get('score'))}/100 <span class="bar"><i style="width:{int(res.get('score') or 0)}%;background:{color}"></i></span></div></div>
  </div>
  <div class="meta" style="margin-top:8px">{'<br>'.join(lines)}</div>
  <div class="tools">Tools: {e(', '.join(str(t) for t in r.get('tools') or []))}</div>
  {findings}
</div>"""


FLOW = """
<div class="flow">
  <span class="step">Agent: find_servers</span><span class="arrow">&rarr;</span>
  <span class="step">Wellknown lookup</span><span class="arrow">&rarr;</span>
  <span class="step">BoxLite micro-VM: install + tools/list<br><small>registry-only network</small></span><span class="arrow">&rarr;</span>
  <span class="step">Same files again, no network</span><span class="arrow">&rarr;</span>
  <span class="step">Checks &rarr; score &rarr; verdict</span><span class="arrow">&rarr;</span>
  <span class="step h">Human decides<br><small>MCP elicitation, approvals page<br>or <code>trust-gate approve</code></small></span><span class="arrow">&rarr;</span>
  <span class="step">Config pinned to the approved version</span>
</div>
<div class="note">The agent has no tool that approves. BLOCK can't be approved. An approval stops counting when the version or the
tool surface changes. Every scan, request, decision and config handed out goes into a hash-chained audit log.</div>
"""


def build(dirs: list[str | Path], out: str | Path = "docs/index.html") -> Path:
    groups = [load_dir(Path(d)) for d in dirs if Path(d).is_dir()]
    all_reports = [(g["name"], r) for g in groups for r in g["reports"]]
    counts = {v: sum(1 for _, r in all_reports if (r.get("result") or {}).get("verdict") == v) for v in ("safe", "review", "block")}
    order = {"block": 0, "review": 1, "safe": 2}
    all_reports.sort(key=lambda x: (order.get((x[1].get("result") or {}).get("verdict"), 3), str(x[1].get("package"))))
    audits = "".join(
        f"<tr><td><code>{e(g['name'])}/audit.jsonl</code></td><td class='{'ok' if g['audit']['ok'] else 'bad'}'>"
        f"{'verified' if g['audit']['ok'] else 'BROKEN at line ' + e(g['audit']['bad'])}</td><td>{e(g['audit']['detail'])}</td></tr>"
        for g in groups if g["audit"]["present"]
    )
    stamp = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC")
    page = f"""<!DOCTYPE html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>MCP Trust Gate: scan results</title><style>{CSS}</style></head>
<body><main>
<h1>MCP Trust Gate</h1>
<p class="sub">MCP servers found on Wellknown, test-run in BoxLite micro-VMs, scored with evidence, and only connected after a human says yes.</p>
<div class="stats">
  <div class="stat"><b>{len(all_reports)}</b>scans</div>
  <div class="stat"><b style="color:{VERDICT_COLOR['safe']}">{counts['safe']}</b>safe</div>
  <div class="stat"><b style="color:{VERDICT_COLOR['review']}">{counts['review']}</b>review</div>
  <div class="stat"><b style="color:{VERDICT_COLOR['block']}">{counts['block']}</b>block</div>
</div>
<h2>How approval works</h2>{FLOW}
<h2>Scanned servers</h2>
{''.join(card(r, src) for src, r in all_reports)}
<h2>Audit chain</h2>
<div class="card"><table><tr><th>Log</th><th>Status</th><th>Detail</th></tr>{audits or '<tr><td colspan=3>No audit logs found.</td></tr>'}</table>
<div class="note">Each line stores the SHA-256 of the line before it. Editing or deleting any line breaks the chain from that point.</div></div>
<footer>Built {e(stamp)} from {e(', '.join(g['name'] for g in groups))}. Partner tech: Wellknown (discovery), BoxLite (micro-VM sandbox).
Text shown from scanned servers is untrusted and displayed as data.</footer>
</main></body></html>
"""
    out = Path(out)
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(page, encoding="utf-8")
    return out
