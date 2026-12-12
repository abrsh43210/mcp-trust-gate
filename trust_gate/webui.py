"""Local approvals page: the human's side of the gate, in a browser.

  trust-gate approvals-ui [--port 8765]

Binds to 127.0.0.1 only and prints a one-time URL with a random token. Opening that URL swaps the
token for an HttpOnly, SameSite=Strict cookie. Every POST also needs a per-session CSRF token and a
matching Origin/Host, so another web page can't decide for you. Everything that came from a scanned
server is HTML-escaped, and the page loads nothing from elsewhere. BLOCK can't be approved here either:
the same Store.decide() refuses it. Each decision is written to the audit log with via="web-ui".
"""
from __future__ import annotations

import hmac
import html
import json
import secrets
import socket
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any
from urllib.parse import parse_qs, urlparse

from .store import GateError, Store, install_config, who

COOKIE = "tg_session"
MAX_BODY = 16_384
VERDICT_COLOR = {"safe": "#1a7f37", "review": "#9a6700", "block": "#cf222e"}
SEV_ORDER = {"critical": 0, "high": 1, "medium": 2, "low": 3}

CSS = """
*{box-sizing:border-box}body{margin:0;font:15px/1.5 -apple-system,Segoe UI,Roboto,Helvetica,Arial,sans-serif;color:#1f2328;background:#f6f8fa}
main{max-width:980px;margin:0 auto;padding:28px 20px 60px}h1{font-size:26px;margin:0}.sub{color:#59636e;margin:4px 0 20px}
.card{background:#fff;border:1px solid #d1d9e0;border-radius:10px;padding:16px 18px;margin:14px 0}
.top{display:flex;justify-content:space-between;gap:12px;flex-wrap:wrap}.name{font-weight:600;font-size:16px;word-break:break-all}
.meta{color:#59636e;font-size:13px}.badge{color:#fff;border-radius:999px;padding:3px 12px;font-weight:600;font-size:13px;text-transform:uppercase}
table{width:100%;border-collapse:collapse;margin-top:10px;font-size:13px}th,td{text-align:left;padding:6px 8px;border-top:1px solid #eaeef2;vertical-align:top}
th{color:#59636e}.ev,pre,code{font-family:ui-monospace,SFMono-Regular,Consolas,monospace;font-size:12px}.ev{word-break:break-word}
pre{background:#f6f8fa;border:1px solid #eaeef2;border-radius:6px;padding:10px;overflow:auto;margin:8px 0 0}
form{display:flex;gap:8px;align-items:center;flex-wrap:wrap;margin-top:12px}input[type=text]{flex:1;min-width:200px;padding:7px 9px;border:1px solid #d1d9e0;border-radius:6px}
button{border:0;border-radius:6px;padding:8px 16px;font-weight:600;cursor:pointer;color:#fff}.ok{background:#1a7f37}.no{background:#cf222e}
button[disabled]{background:#8c959f;cursor:not-allowed}.flash{border-radius:8px;padding:10px 14px;margin:12px 0}
.good{background:#dafbe1;border:1px solid #4ac26b}.bad{background:#ffebe9;border:1px solid #ff8182}.empty{color:#59636e}
"""


def e(x: Any) -> str:
    return html.escape("" if x is None else str(x), quote=True)


def _findings(rep: dict[str, Any], limit: int = 5) -> str:
    fs = sorted(rep.get("findings") or [], key=lambda f: SEV_ORDER.get(f.get("severity"), 9))
    if not fs:
        return "<div class='meta' style='margin-top:8px'>No findings.</div>"
    rows = "".join(f"<tr><td>{e(f.get('severity'))}</td><td><code>{e(f.get('rule'))}</code></td><td><code>{e(f.get('tool'))}</code></td>"
                   f"<td class='ev'>{e(f.get('evidence'))}</td></tr>" for f in fs[:limit])
    more = f"<div class='meta'>and {len(fs) - limit} more in the report</div>" if len(fs) > limit else ""
    return f"<table><tr><th>Severity</th><th>Rule</th><th>Tool</th><th>Evidence</th></tr>{rows}</table>{more}"


def render(store: Store, csrf: str, flash: str = "", flash_ok: bool = True) -> str:
    cards = []
    for p in store.list_pending():
        try:
            rep = store.get_report(p["scan_id"])
        except GateError:
            continue
        res = rep.get("result") or {}
        verdict = res.get("verdict")
        color = VERDICT_COLOR.get(verdict, "#57606a")
        try:
            cfg = json.dumps(install_config(rep), indent=2)
        except (GateError, ValueError) as ex:
            cfg = f"(no config can be issued: {ex})"
        block = verdict in ("block", "error")
        cards.append(f"""
<div class="card">
  <div class="top"><div><div class="name">{e(rep.get('package') or rep.get('spec'))}</div>
    <div class="meta">request <code>{e(p['id'])}</code> &middot; version {e(rep.get('resolved_version'))} &middot; {e(rep.get('tool_count'))} tools
    &middot; asked by {e(p.get('requested_by'))} at {e(p.get('requested_at'))}</div>
    <div class="meta">sandbox: {e((rep.get('run') or {}).get('sandbox'))} &middot; network: {e((rep.get('run') or {}).get('network'))}</div></div>
    <div><span class="badge" style="background:{color}">{e(verdict)}</span> <span class="meta">score {e(res.get('score'))}/100</span></div></div>
  {_findings(rep)}
  <div class="meta" style="margin-top:10px">Config the agent gets if you approve (pinned to this version):</div>
  <pre>{e(cfg)}</pre>
  <form method="post" action="/decide">
    <input type="hidden" name="csrf" value="{e(csrf)}"><input type="hidden" name="id" value="{e(p['id'])}">
    <input type="text" name="note" maxlength="500" placeholder="Note for the audit log (optional)">
    <button class="ok" name="decision" value="approve"{' disabled title="BLOCK verdicts cannot be approved"' if block else ''}>Approve</button>
    <button class="no" name="decision" value="deny">Deny</button>
  </form>
</div>""")
    body = "".join(cards) or "<div class='card empty'>Nothing is waiting for your decision.</div>"
    fl = f"<div class='flash {'good' if flash_ok else 'bad'}'>{e(flash)}</div>" if flash else ""
    return f"""<!DOCTYPE html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>Trust Gate approvals</title><style>{CSS}</style></head><body><main>
<h1>Trust Gate approvals</h1>
<p class="sub">An agent asked to connect to these MCP servers. Only you can say yes. Text from scanned servers is shown as data.</p>
{fl}{body}
<p class="meta">Every decision is written to the hash-chained audit log at <code>{e(store.audit.path)}</code>. Reload to see new requests.</p>
</main></body></html>"""


class _State:
    def __init__(self, store: Store, port: int, token: str):
        self.store, self.port, self.token = store, port, token
        self.sessions: dict[str, str] = {}  # session id -> csrf token


def make_handler(state: _State):
    allowed_hosts = {f"127.0.0.1:{state.port}", f"localhost:{state.port}"}

    class Handler(BaseHTTPRequestHandler):
        server_version = "trust-gate"
        sys_version = ""

        def log_message(self, fmt, *args):  # keep the token out of logs
            pass

        def _send(self, code: int, body: str = "", headers: dict[str, str] | None = None) -> None:
            data = body.encode("utf-8")
            self.send_response(code)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.send_header("Content-Length", str(len(data)))
            self.send_header("Content-Security-Policy",
                             "default-src 'none'; style-src 'unsafe-inline'; form-action 'self'; frame-ancestors 'none'; base-uri 'none'")
            self.send_header("X-Frame-Options", "DENY")
            self.send_header("X-Content-Type-Options", "nosniff")
            self.send_header("Referrer-Policy", "same-origin")  # "no-referrer" makes Chromium send Origin: null on form posts
            self.send_header("Cache-Control", "no-store")
            for k, v in (headers or {}).items():
                self.send_header(k, v)
            self.end_headers()
            self.wfile.write(data)

        def _host_ok(self) -> bool:
            return self.headers.get("Host", "") in allowed_hosts  # blocks DNS rebinding

        def _session(self) -> str | None:
            for part in (self.headers.get("Cookie") or "").split(";"):
                k, _, v = part.strip().partition("=")
                if k == COOKIE and v in state.sessions:
                    return v
            return None

        def do_GET(self):
            if not self._host_ok():
                return self._send(421, "wrong host")
            u = urlparse(self.path)
            if u.path != "/":
                return self._send(404, "not found")
            t = (parse_qs(u.query).get("t") or [""])[0]
            if t:
                if not state.token:
                    return self._send(403, "This link was already used. Restart <code>trust-gate approvals-ui</code> for a new one.")
                if not hmac.compare_digest(t.encode("utf-8"), state.token.encode("utf-8")):
                    return self._send(403, "bad token")
                state.token = None  # one-time: the link works once, then only the session cookie does
                sid = secrets.token_urlsafe(24)
                state.sessions[sid] = secrets.token_urlsafe(24)
                return self._send(303, "", {"Location": "/",
                                            "Set-Cookie": f"{COOKIE}={sid}; HttpOnly; SameSite=Strict; Path=/"})
            sid = self._session()
            if not sid:
                return self._send(403, "Open the link printed by <code>trust-gate approvals-ui</code>.")
            flash = (parse_qs(u.query).get("m") or [""])[0]
            ok = (parse_qs(u.query).get("ok") or ["1"])[0] == "1"
            return self._send(200, render(state.store, state.sessions[sid], flash[:300], ok))

        def do_POST(self):
            if not self._host_ok():
                return self._send(421, "wrong host")
            origin = self.headers.get("Origin")
            if not origin or urlparse(origin).netloc not in allowed_hosts:  # browsers send Origin on form posts
                return self._send(403, "cross-origin request refused")
            sid = self._session()
            if not sid:
                return self._send(403, "no session")
            if urlparse(self.path).path != "/decide":
                return self._send(404, "not found")
            try:
                n = int(self.headers.get("Content-Length") or 0)
            except ValueError:
                return self._send(400, "bad Content-Length")
            if n < 0 or n > MAX_BODY:
                return self._send(413, "too large")
            form = parse_qs(self.rfile.read(n).decode("utf-8", "replace"))
            g = lambda k: (form.get(k) or [""])[0]  # noqa: E731
            if not hmac.compare_digest(g("csrf").encode("utf-8"), state.sessions[sid].encode("utf-8")):
                return self._send(403, "bad CSRF token")
            decision, rid, note = g("decision"), g("id"), g("note")[:500] or None
            try:
                if decision not in ("approve", "deny"):
                    raise GateError("decision must be approve or deny")
                scan_id = state.store.resolve_id(rid)
                rec = state.store.decide(scan_id, decision, decided_by=who(), via="web-ui", note=note)
                msg, ok = f"{rec['package']} {rec['version']}: {rec['decision']}d by {rec['decided_by']}.", "1"
            except GateError as ex:
                msg, ok = str(ex), "0"
            from urllib.parse import quote

            return self._send(303, "", {"Location": f"/?ok={ok}&m={quote(msg)}"})

    return Handler


def free_port(preferred: int) -> int:
    with socket.socket() as s:
        try:
            s.bind(("127.0.0.1", preferred))
            return s.getsockname()[1]
        except OSError:
            s.bind(("127.0.0.1", 0))
            return s.getsockname()[1]


def make_server(store: Store, port: int = 8765, token: str | None = None) -> tuple[ThreadingHTTPServer, str]:
    port = free_port(port)
    state = _State(store, port, token or secrets.token_urlsafe(24))
    srv = ThreadingHTTPServer(("127.0.0.1", port), make_handler(state))
    return srv, f"http://127.0.0.1:{port}/?t={state.token}"


def serve(store: Store, port: int = 8765) -> None:
    srv, url = make_server(store, port)
    print("Trust Gate approvals page (this computer only). Open:\n\n  " + url + "\n\nPress Ctrl+C to stop.", flush=True)
    try:
        srv.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        srv.server_close()
