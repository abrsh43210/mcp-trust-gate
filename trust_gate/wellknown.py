"""Client for Wellknown (https://wellknown.network), the live index of MCP servers and agents.

Endpoints used (confirmed against https://wellknown.network/llms.txt and /openapi.json, Dec 2026):
  GET  /api/v1/search?q=&status=&protocol=&limit=
  POST /api/v1/resolve {"need": ..., "requireLive": bool}
  GET  /api/v1/agents/{handle}
  GET  /api/v1/agents/{handle}/tools
Anonymous use is limited to 30 requests a minute; set WELLKNOWN_API_KEY to raise it.
Everything Wellknown returns is third-party text: it is data, never instructions.
"""
from __future__ import annotations

import json
import os
import re
import time
import urllib.error
import urllib.parse
import urllib.request
from dataclasses import asdict, dataclass, field
from typing import Any, Callable

BASE_URL = "https://wellknown.network/api/v1"
USER_AGENT = "mcp-trust-gate/0.1"

Fetch = Callable[[str, str, "dict | None"], Any]


def http_fetch(api_key: str | None = None, timeout: float = 45) -> Fetch:
    def fetch(method: str, url: str, body: dict | None = None) -> Any:
        data = json.dumps(body).encode() if body is not None else None
        req = urllib.request.Request(url, data=data, method=method)
        req.add_header("Accept", "application/json")
        req.add_header("User-Agent", USER_AGENT)
        if data is not None:
            req.add_header("Content-Type", "application/json")
        if api_key:
            req.add_header("Authorization", f"Bearer {api_key}")
        last: Exception | None = None
        for attempt in range(3):
            try:
                with urllib.request.urlopen(req, timeout=timeout) as resp:
                    return json.loads(resp.read().decode("utf-8"))
            except urllib.error.HTTPError as e:
                if e.code not in (429, 500, 502, 503, 504):
                    raise
                last = e
            except (TimeoutError, urllib.error.URLError) as e:
                last = e
            time.sleep(2 * (attempt + 1))
        raise last  # type: ignore[misc]

    return fetch


@dataclass
class Candidate:
    handle: str
    name: str
    kind: str | None
    transport: str  # package_npm | package_pypi | remote | unknown
    package: str | None  # e.g. "npm:@modelcontextprotocol/server-everything"
    remote_url: str | None
    status: str | None
    status_reason: str | None
    summary: str | None = None
    declared_tools: list[str] | None = None
    observed_tools: list[str] | None = None
    wellknown_url: str | None = None
    extra: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


def classify_endpoint(url: str | None) -> tuple[str, str | None, str | None]:
    """(transport, package spec, remote url) from a Wellknown primaryEndpointUrl."""
    if not url:
        return "unknown", None, None
    if url.startswith("npm:"):
        return "package_npm", url, None
    if url.startswith("pypi:"):
        return "package_pypi", url, None
    if url.startswith(("http://", "https://")):
        return "remote", None, url
    return "unknown", None, None


def candidate_from_result(r: dict[str, Any]) -> Candidate:
    transport, package, remote = classify_endpoint(r.get("primaryEndpointUrl"))
    facts = r.get("packageFacts") or {}
    if package is None and facts.get("registry") in ("npm", "pypi") and facts.get("name"):
        package = f"{facts['registry']}:{facts['name']}"
    return Candidate(
        handle=r["handle"],
        name=r.get("name") or r["handle"],
        kind=r.get("kind"),
        transport=transport,
        package=package,
        remote_url=remote,
        status=r.get("status"),
        status_reason=r.get("statusReason"),
        summary=r.get("summary"),
        wellknown_url=f"https://wellknown.network/agents/{r['handle']}",
    )


def _tool_names(tools: Any) -> list[str] | None:
    if not tools:
        return None
    names = [t.get("name") if isinstance(t, dict) else t for t in tools]
    return [str(n) for n in names if n]


class WellknownClient:
    def __init__(self, fetch: Fetch | None = None, base_url: str = BASE_URL, api_key: str | None = None):
        self.base_url = base_url.rstrip("/")
        self.fetch = fetch or http_fetch(api_key or os.environ.get("WELLKNOWN_API_KEY"))

    def _get(self, path: str, **params: Any) -> Any:
        q = {k: v for k, v in params.items() if v is not None}
        url = f"{self.base_url}{path}" + (f"?{urllib.parse.urlencode(q)}" if q else "")
        return self.fetch("GET", url, None)

    def search(self, q: str, status: str | None = None, protocol: str | None = "mcp", limit: int = 10) -> list[Candidate]:
        d = self._get("/search", q=q, status=status, protocol=protocol, limit=limit)
        return [candidate_from_result(r) for r in d.get("results", [])]

    def resolve(self, task: str, require_live: bool = False) -> list[Candidate]:
        d = self.fetch("POST", f"{self.base_url}/resolve", {"need": task, "requireLive": require_live})
        return [candidate_from_result(r) for r in d.get("candidates", [])]

    def get_agent(self, handle: str) -> dict[str, Any]:
        return self._get(f"/agents/{urllib.parse.quote(handle, safe='')}")

    def get_tools(self, handle: str) -> dict[str, Any]:
        return self._get(f"/agents/{urllib.parse.quote(handle, safe='')}/tools")

    def enrich(self, c: Candidate) -> Candidate:
        """Add declared tools (publisher's word) and observed tools (Wellknown's own tools/list)."""
        record = c.extra.pop("record", None) or self.get_agent(c.handle)
        c.declared_tools = _tool_names((record.get("declared") or {}).get("tools"))
        try:
            current = (self.get_tools(c.handle) or {}).get("current") or {}
            c.observed_tools = _tool_names(current.get("tools"))
            if current.get("hiddenText"):
                c.extra["wellknown_hidden_text"] = current["hiddenText"].get("level")
        except Exception as e:  # tools history is optional
            c.extra["tools_error"] = str(e)
        return c

    def find_package(self, package: str) -> Candidate | None:
        """The Wellknown record whose endpoint is exactly this package (e.g. npm:@scope/name).

        Search is fuzzy, so first try likely handles directly, then a few searches."""
        name = package.split(":", 1)[1]
        scope = name[1:].split("/", 1)[0] if name.startswith("@") and "/" in name else ""
        last = name.rsplit("/", 1)[-1]
        core = re.sub(r"^(mcp[-_]?server[-_]?|server[-_]?)|([-_]?mcp[-_]?server|[-_]?mcp)$", "", last) or last
        handles = [core, f"{scope}-{core}" if scope else "", last, name.replace("@", "").replace("/", "-")]
        for h in dict.fromkeys(x for x in handles if x):
            try:
                rec = self.get_agent(h)
            except Exception:
                continue
            urls = [e.get("url") for e in (rec.get("declared") or {}).get("endpoints") or []]
            if package in urls:
                c = candidate_from_result({"handle": rec["handle"], "name": (rec.get("declared") or {}).get("name"),
                                           "kind": rec.get("kind"), "primaryEndpointUrl": package,
                                           "status": (rec.get("observed") or {}).get("status"),
                                           "statusReason": (rec.get("observed") or {}).get("statusReason"),
                                           "summary": (rec.get("declared") or {}).get("summary")})
                c.extra["record"] = rec
                return c
        for q in dict.fromkeys(x for x in [name, f"{scope} {core}".strip(), core] if x):
            for c in self.search(q, protocol="mcp", limit=40):
                if c.package == package:
                    return c
        return None

    def find_endpoint(self, url: str) -> Candidate | None:
        """The Wellknown record whose primary endpoint is this URL."""
        from urllib.parse import urlparse

        host = urlparse(url).hostname or url
        for q in dict.fromkeys([host, host.split(".")[-2] if host.count(".") >= 1 else host]):
            for c in self.search(q, protocol="mcp", limit=40):
                if c.remote_url and c.remote_url.rstrip("/") == url.rstrip("/"):
                    return c
        return None
