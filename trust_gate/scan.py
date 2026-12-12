"""Scan MCP server packages: Wellknown lookup -> BoxLite test run -> checks -> report + audit line.

python -m trust_gate.scan npm:@modelcontextprotocol/server-everything npm:@modelcontextprotocol/server-memory
Options: --out reports  --no-wellknown  --local (developer only: no sandbox)
"""
from __future__ import annotations

import argparse
import hashlib
import json
import re
import sys
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from . import checks
from .audit import AuditLog
from .sandbox import PackageSpec, bare_name, run
from .wellknown import WellknownClient


def slug(text: str) -> str:
    return re.sub(r"[^A-Za-z0-9._-]+", "_", text).strip("_")[:80]


def wellknown_lookup(client: WellknownClient, spec: PackageSpec) -> dict[str, Any] | None:
    if spec.kind == "remote":
        ref = spec.name
        c = client.find_endpoint(ref)
    else:
        ref = spec.registry_ref
        if not ref:
            return None
        c = client.find_package(ref)
    if not c:
        return {"found": False, "searched_for": ref}
    client.enrich(c)
    return {"found": True, **c.to_dict()}


def scan_one(spec_text: str, client: WellknownClient | None, local: bool = False, runner: Any = None) -> dict[str, Any]:
    spec = PackageSpec.parse(spec_text)
    report: dict[str, Any] = {"spec": str(spec), "scanned_at": datetime.now(timezone.utc).isoformat(timespec="seconds")}
    if client:
        try:
            report["wellknown"] = wellknown_lookup(client, spec)
        except Exception as e:
            report["wellknown"] = {"found": False, "error": f"{type(e).__name__}: {e}"}
    try:
        report["run"] = runner(spec) if runner else run(spec, local=local)
    except Exception as e:
        report["run"] = {"probe": {"ok": False, "tools": [], "error": f"{type(e).__name__}: {e}"}}
    probe = report["run"]["probe"]
    tools = probe.get("tools") or []
    wk = report.get("wellknown") or {}
    declared = wk.get("declared_tools") or wk.get("observed_tools")
    instructions = probe.get("instructions")
    findings = checks.scan_tools(tools, declared, instructions)
    findings.extend(checks.check_network_behaviour(probe, report["run"].get("offline_probe"), report["run"].get("allow_net")))
    off = report["run"].get("offline_probe")
    if off is not None:
        report["behaviour"] = {
            "online_tools": len(tools), "offline_tools": len(off.get("tools") or []), "offline_ok": off.get("ok"),
            "same_surface": checks.surface_hash(tools) == checks.surface_hash(off.get("tools") or []),
            "network_attempts": checks.network_attempts((probe.get("stderr") or "") + "\n" + (off.get("stderr") or ""),
                                                        report["run"].get("allow_net")),
        }
    if not probe.get("ok"):
        findings.append({"rule": "probe_failed", "severity": "high", "tool": None, "evidence": str(probe.get("error"))[:300]})
    report["package"] = bare_name(spec) if spec.kind != "dir" else str(spec)
    report["resolved_version"] = report["run"].get("resolved_version")
    report["tool_count"] = len(tools)
    report["tools"] = [t.get("name") for t in tools]
    if instructions:
        report["server_instructions"] = instructions
    # The surface the model sees: tools, plus the server's instructions when it sends any.
    surface: Any = {"tools": tools, "instructions": instructions} if instructions else tools
    report["tool_surface_sha256"] = hashlib.sha256(json.dumps(surface, sort_keys=True).encode()).hexdigest()
    report["findings"] = findings
    report["result"] = checks.score(findings)
    if not probe.get("ok") or not tools or (spec.kind in ("npm", "pypi") and not report["resolved_version"]):
        # Nothing was actually checked: never let a failed scan look approvable.
        report["result"] = {**report["result"], "score": 0, "verdict": "error",
                            "reason": "the scan did not complete, so the server's tools were not checked"}
    return report


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(prog="trust_gate.scan")
    ap.add_argument("packages", nargs="+", help="npm:<pkg>, pypi:<pkg> or dir:<path>; whitespace or comma separated")
    ap.add_argument("--out", default="reports")
    ap.add_argument("--no-wellknown", action="store_true")
    ap.add_argument("--local", action="store_true", help="developer only: run on this machine without a sandbox")
    a = ap.parse_args(argv)
    specs = [s for p in a.packages for s in re.split(r"[\s,]+", p) if s and not s.startswith("#")]
    out = Path(a.out)
    out.mkdir(parents=True, exist_ok=True)
    audit = AuditLog(out / "audit.jsonl")
    client = None if a.no_wellknown else WellknownClient()
    summary = []
    for s in specs:
        print(f"--- scanning {s}", flush=True)
        rep = scan_one(s, client, local=a.local)
        path = out / f"{slug(rep['spec'])}.json"
        path.write_text(json.dumps(rep, indent=2, ensure_ascii=False), encoding="utf-8", errors="backslashreplace")
        file_hash = hashlib.sha256(path.read_bytes()).hexdigest()
        audit.append("scan", {"spec": rep["spec"], "report": path.name, "report_sha256": file_hash,
                              "tool_surface_sha256": rep["tool_surface_sha256"], **rep["result"]})
        r = rep["result"]
        line = {"spec": rep["spec"], "tools": rep["tool_count"], "score": r["score"], "verdict": r["verdict"],
                "findings": len(rep["findings"]), "network": rep["run"].get("network"),
                "offline_same_surface": (rep.get("behaviour") or {}).get("same_surface"),
                "wellknown": (rep.get("wellknown") or {}).get("handle")}
        summary.append(line)
        print(json.dumps(line), flush=True)
        for f in rep["findings"]:
            print(f"    [{f['severity']}] {f['rule']} {f['tool'] or ''}: {f['evidence'][:160]}", flush=True)
    ok, bad, why = audit.verify()
    (out / "summary.json").write_text(json.dumps({"results": summary, "audit": {"ok": ok, "detail": why}}, indent=2), encoding="utf-8")
    print(f"audit chain: {'OK' if ok else 'BROKEN at line ' + str(bad)} ({why})")
    return 0 if all(x["tools"] > 0 for x in summary) else 1


if __name__ == "__main__":
    sys.exit(main())
