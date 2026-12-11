"""Where Trust Gate keeps scans, approvals and its audit log (default ~/.trust-gate, or TRUST_GATE_HOME).

Approval rules:
- Only a human decides: through MCP elicitation in their client, or `trust-gate approve|deny` in their own terminal.
- An approval is bound to the package, the exact version that was scanned and the hash of its tool surface.
  If any of those change, the approval no longer counts and the server must be scanned and approved again.
- BLOCK verdicts can never be approved.
"""
from __future__ import annotations

import getpass
import hashlib
import json
import os
import secrets
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from .audit import AuditLog


def now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def default_home() -> Path:
    return Path(os.environ.get("TRUST_GATE_HOME") or Path.home() / ".trust-gate")


class GateError(Exception):
    pass


class Store:
    def __init__(self, home: str | os.PathLike | None = None):
        self.home = Path(home) if home else default_home()
        for sub in ("reports", "approvals", "pending"):
            (self.home / sub).mkdir(parents=True, exist_ok=True)
        self.audit = AuditLog(self.home / "audit.jsonl")

    # --- reports ---------------------------------------------------------------------
    def save_report(self, report: dict[str, Any]) -> str:
        seed = f"{report.get('spec')}|{report.get('resolved_version')}|{report.get('tool_surface_sha256')}|{now()}|{secrets.token_hex(4)}"
        scan_id = "scan_" + hashlib.sha256(seed.encode()).hexdigest()[:12]
        report = {**report, "scan_id": scan_id}
        path = self.home / "reports" / f"{scan_id}.json"
        path.write_text(json.dumps(report, indent=2, ensure_ascii=False), encoding="utf-8")
        self.audit.append("scan", {
            "scan_id": scan_id, "spec": report.get("spec"), "package": report.get("package"),
            "version": report.get("resolved_version"), "tool_surface_sha256": report.get("tool_surface_sha256"),
            "report_sha256": hashlib.sha256(path.read_bytes()).hexdigest(), **(report.get("result") or {}),
        })
        return scan_id

    def get_report(self, scan_id: str) -> dict[str, Any]:
        if not scan_id.startswith("scan_") or not scan_id[5:].isalnum():
            raise GateError(f"not a scan id: {scan_id!r}")
        path = self.home / "reports" / f"{scan_id}.json"
        if not path.exists():
            raise GateError(f"no scan with id {scan_id}")
        return json.loads(path.read_text(encoding="utf-8"))

    # --- approvals -------------------------------------------------------------------
    @staticmethod
    def _key(package: str) -> str:
        return hashlib.sha256(package.encode()).hexdigest()[:16]

    def _approval_path(self, package: str) -> Path:
        return self.home / "approvals" / f"{self._key(package)}.json"

    def get_approval(self, package: str) -> dict[str, Any] | None:
        p = self._approval_path(package)
        return json.loads(p.read_text(encoding="utf-8")) if p.exists() else None

    def decide(self, scan_id: str, decision: str, decided_by: str, via: str, note: str | None = None) -> dict[str, Any]:
        """Record a human decision ('approve' or 'deny') for a scan."""
        if decision not in ("approve", "deny"):
            raise GateError("decision must be approve or deny")
        rep = self.get_report(scan_id)
        verdict = (rep.get("result") or {}).get("verdict")
        if decision == "approve" and verdict == "block":
            self.audit.append("approve_refused", {"scan_id": scan_id, "package": rep.get("package"), "reason": "verdict is block",
                                                  "decided_by": decided_by, "via": via})
            raise GateError("this server was scored BLOCK and cannot be approved")
        record = {
            "decision": decision, "scan_id": scan_id, "package": rep.get("package"), "spec": rep.get("spec"),
            "version": rep.get("resolved_version"), "tool_surface_sha256": rep.get("tool_surface_sha256"),
            "score": (rep.get("result") or {}).get("score"), "verdict": verdict,
            "decided_by": decided_by, "via": via, "decided_at": now(), "note": note,
        }
        self._approval_path(rep["package"]).write_text(json.dumps(record, indent=2), encoding="utf-8")
        self.audit.append(decision, record)
        for p in (self.home / "pending").glob("*.json"):
            if json.loads(p.read_text(encoding="utf-8")).get("scan_id") == scan_id:
                p.unlink()
        return record

    def approval_status(self, rep: dict[str, Any]) -> tuple[bool, str]:
        """(usable, reason) for the approval that covers this scan's package."""
        a = self.get_approval(rep.get("package") or "")
        if not a:
            return False, "no human approval recorded for this server yet"
        if a["decision"] != "approve":
            return False, f"denied by {a['decided_by']} at {a['decided_at']}"
        if a.get("version") != rep.get("resolved_version"):
            return False, f"approval was for version {a.get('version')}, this scan found {rep.get('resolved_version')}; approve again"
        if a.get("tool_surface_sha256") != rep.get("tool_surface_sha256"):
            return False, "the server's tools changed since it was approved; approve again"
        return True, f"approved by {a['decided_by']} via {a['via']} at {a['decided_at']}"

    # --- pending requests ------------------------------------------------------------
    def add_pending(self, scan_id: str, requested_by: str) -> dict[str, Any]:
        rep = self.get_report(scan_id)
        pid = "req_" + secrets.token_hex(4)
        rec = {"id": pid, "scan_id": scan_id, "package": rep.get("package"), "version": rep.get("resolved_version"),
               "score": (rep.get("result") or {}).get("score"), "verdict": (rep.get("result") or {}).get("verdict"),
               "requested_by": requested_by, "requested_at": now()}
        (self.home / "pending" / f"{pid}.json").write_text(json.dumps(rec, indent=2), encoding="utf-8")
        self.audit.append("approval_requested", rec)
        return rec

    def list_pending(self) -> list[dict[str, Any]]:
        return [json.loads(p.read_text(encoding="utf-8")) for p in sorted((self.home / "pending").glob("*.json"))]

    def resolve_id(self, ident: str) -> str:
        """Accept a pending request id or a scan id; return the scan id."""
        if ident.startswith("req_"):
            p = self.home / "pending" / f"{ident}.json"
            if not p.exists():
                raise GateError(f"no pending request {ident}")
            return json.loads(p.read_text(encoding="utf-8"))["scan_id"]
        return ident


def install_config(rep: dict[str, Any]) -> dict[str, Any]:
    """claude_desktop_config.json style entry pinned to the scanned version."""
    from .sandbox import PackageSpec

    spec = PackageSpec.parse(rep["spec"])
    version = rep.get("resolved_version")
    name = (rep.get("package") or "server").rsplit("/", 1)[-1]
    if spec.kind == "npm":
        pinned = f"{rep['package']}@{version}" if version else rep["package"]
        entry = {"command": "npx", "args": ["-y", pinned, *spec.args]}
    elif spec.kind == "pypi":
        pinned = f"{rep['package']}=={version}" if version else rep["package"]
        entry = {"command": "uvx", "args": ["--from", pinned, *(spec.args or [rep["package"]])]}
    elif spec.kind == "remote":
        from urllib.parse import urlparse

        name = (urlparse(spec.name).hostname or "remote").replace(".", "-")
        entry = {"type": "http", "url": spec.name}
    else:
        entry = {"command": "node", "args": [str(Path(spec.name).resolve() / (spec.args[0] if spec.args else "index.js"))]}
    return {"mcpServers": {name: entry}}


def who() -> str:
    try:
        return getpass.getuser()
    except Exception:
        return "unknown"
