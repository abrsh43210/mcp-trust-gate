"""Read the tool surface of a remote MCP server over Streamable HTTP (initialize + tools/list).

Runs from the host with no credentials and short timeouts. Only public https endpoints are allowed,
so an agent can't use Trust Gate to reach localhost or a private network (set allow_private for tests).
"""
from __future__ import annotations

import ipaddress
import json
import socket
import time
import urllib.error
import urllib.request
from typing import Any
from urllib.parse import urlparse

PROTOCOL_VERSION = "2025-06-18"
USER_AGENT = "mcp-trust-gate/0.1"


class RemoteError(Exception):
    pass


def check_url(url: str, allow_private: bool = False) -> None:
    u = urlparse(url)
    if u.scheme != "https" and not (allow_private and u.scheme == "http"):
        raise RemoteError("only https:// endpoints are scanned")
    if not u.hostname:
        raise RemoteError("no host in URL")
    if allow_private:
        return
    try:
        infos = socket.getaddrinfo(u.hostname, u.port or 443, proto=socket.IPPROTO_TCP)
    except socket.gaierror as e:
        raise RemoteError(f"cannot resolve {u.hostname}: {e}") from e
    for info in infos:
        ip = ipaddress.ip_address(info[4][0])
        if ip.is_private or ip.is_loopback or ip.is_link_local or ip.is_reserved or ip.is_multicast or ip.is_unspecified:
            raise RemoteError(f"{u.hostname} resolves to a non-public address ({ip}); refused")


def _parse_body(raw: bytes, content_type: str) -> list[dict[str, Any]]:
    text = raw.decode("utf-8", "replace")
    if "text/event-stream" in content_type:
        msgs, data = [], []
        for line in text.splitlines() + [""]:
            if line.startswith("data:"):
                data.append(line[5:].lstrip())
            elif not line.strip() and data:
                try:
                    msgs.append(json.loads("\n".join(data)))
                except ValueError:
                    pass
                data = []
        return msgs
    if not text.strip():
        return []
    d = json.loads(text)
    return d if isinstance(d, list) else [d]


class _Session:
    def __init__(self, url: str, timeout: float):
        self.url, self.timeout, self.session_id = url, timeout, None

    def post(self, msg: dict[str, Any]) -> list[dict[str, Any]]:
        req = urllib.request.Request(self.url, data=json.dumps(msg).encode(), method="POST")
        req.add_header("Content-Type", "application/json")
        req.add_header("Accept", "application/json, text/event-stream")
        req.add_header("User-Agent", USER_AGENT)
        req.add_header("MCP-Protocol-Version", PROTOCOL_VERSION)
        if self.session_id:
            req.add_header("Mcp-Session-Id", self.session_id)
        try:
            with urllib.request.urlopen(req, timeout=self.timeout) as resp:
                sid = resp.headers.get("Mcp-Session-Id")
                if sid:
                    self.session_id = sid
                return _parse_body(resp.read(4_000_000), resp.headers.get("Content-Type", ""))
        except urllib.error.HTTPError as e:
            if e.code in (401, 403):
                raise RemoteError(f"endpoint needs authentication (HTTP {e.code}); Trust Gate scans without credentials") from e
            raise RemoteError(f"HTTP {e.code} from endpoint") from e

    def request(self, rid: int, method: str, params: dict[str, Any]) -> dict[str, Any]:
        for m in self.post({"jsonrpc": "2.0", "id": rid, "method": method, "params": params}):
            if m.get("id") == rid:
                if "error" in m:
                    raise RemoteError(f"{method} failed: {json.dumps(m['error'])[:300]}")
                return m.get("result") or {}
        raise RemoteError(f"no response to {method}")


def probe_http(url: str, timeout: float = 20, allow_private: bool = False) -> dict[str, Any]:
    """Same result shape as the stdio probe drivers."""
    started = time.time()
    result: dict[str, Any] = {"ok": False, "serverInfo": None, "protocolVersion": None, "capabilities": None,
                              "tools": [], "stderr": "", "error": None}
    try:
        check_url(url, allow_private)
        s = _Session(url, timeout)
        init = s.request(1, "initialize", {"protocolVersion": PROTOCOL_VERSION, "capabilities": {},
                                           "clientInfo": {"name": "mcp-trust-gate", "version": "0.1.0"}})
        result.update(serverInfo=init.get("serverInfo"), protocolVersion=init.get("protocolVersion"),
                      capabilities=init.get("capabilities"))
        s.post({"jsonrpc": "2.0", "method": "notifications/initialized"})
        cursor, rid = None, 2
        while rid < 50:
            r = s.request(rid, "tools/list", {"cursor": cursor} if cursor else {})
            result["tools"].extend(r.get("tools") or [])
            cursor = r.get("nextCursor")
            rid += 1
            if not cursor:
                break
        result["ok"] = True
    except (RemoteError, urllib.error.URLError, TimeoutError, ValueError, OSError) as e:
        result["error"] = str(e)
    result["elapsed_ms"] = int((time.time() - started) * 1000)
    return result


def run_remote(url: str, allow_private: bool = False) -> dict[str, Any]:
    probe = probe_http(url, allow_private=allow_private)
    return {
        "spec": url, "sandbox": "none: remote endpoint queried from the host (no credentials, tools/list only)",
        "network": f"host -> {urlparse(url).hostname}", "allow_net": [urlparse(url).hostname or ""],
        "server_command": None, "resolved_version": (probe.get("serverInfo") or {}).get("version"), "probe": probe,
    }
