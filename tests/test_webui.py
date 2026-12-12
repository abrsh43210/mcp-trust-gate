"""Approvals page: token, CSRF, host/origin checks, escaping, BLOCK refusal, audit."""
import http.client
import json
import re
import threading
from urllib.parse import urlencode, urlparse

import pytest

from trust_gate.store import Store
from trust_gate.webui import make_server


def report(verdict="safe", score=100, pkg="@demo/server", evidence="ok", spec=None):
    return {"spec": spec or f"npm:{pkg}", "package": pkg, "resolved_version": "1.2.3", "tool_count": 1, "tools": ["t"],
            "tool_surface_sha256": "abc", "result": {"score": score, "verdict": verdict},
            "findings": [{"rule": "hidden_instruction", "severity": "high", "tool": "t", "evidence": evidence}],
            "run": {"sandbox": "boxlite", "network": "disabled"}}


@pytest.fixture
def ui(tmp_path):
    store = Store(tmp_path)
    srv, url = make_server(store, port=0)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    u = urlparse(url)
    yield store, u.port, u.query[2:]
    srv.shutdown()
    srv.server_close()


def req(port, method, path, body=None, headers=None):
    c = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
    h = {"Host": f"127.0.0.1:{port}", **(headers or {})}
    if body is not None:
        body = urlencode(body)
        h["Content-Type"] = "application/x-www-form-urlencoded"
    c.request(method, path, body=body, headers=h)
    r = c.getresponse()
    return r.status, dict(r.getheaders()), r.read().decode()


def login(port, token):
    status, headers, _ = req(port, "GET", f"/?t={token}")
    assert status == 303 and "HttpOnly" in headers["Set-Cookie"] and "SameSite=Strict" in headers["Set-Cookie"]
    cookie = headers["Set-Cookie"].split(";")[0]
    _, _, page = req(port, "GET", "/", headers={"Cookie": cookie})
    csrf = re.search(r'name="csrf" value="([^"]+)"', page)
    return cookie, (csrf.group(1) if csrf else None), page


def test_token_required(ui):
    store, port, token = ui
    assert req(port, "GET", "/")[0] == 403
    assert req(port, "GET", "/?t=wrong")[0] == 403
    assert req(port, "GET", f"/?t={token}", headers={"Host": f"evil.example:{port}"})[0] == 421
    assert login(port, token)[0].startswith("tg_session=")


def test_escaping_and_approve_writes_audit(ui):
    store, port, token = ui
    sid = store.save_report(report(pkg="@demo/<b>x</b>", spec="npm:@demo/x", evidence="<script>alert(1)</script>"))
    pend = store.add_pending(sid, "test-client")
    cookie, csrf, page = login(port, token)
    assert "<script>alert(1)" not in page and "&lt;script&gt;alert(1)" in page and "&lt;b&gt;x" in page
    assert "Content-Security-Policy" in req(port, "GET", "/", headers={"Cookie": cookie})[1]
    status, headers, _ = req(port, "POST", "/decide", {"csrf": csrf, "id": pend["id"], "decision": "approve", "note": "looks fine"},
                             {"Cookie": cookie, "Origin": f"http://127.0.0.1:{port}"})
    assert status == 303 and "ok=1" in headers["Location"]
    last = [json.loads(l) for l in store.audit.path.read_text(encoding="utf-8").splitlines()][-1]
    assert last["event"] == "approve" and last["data"]["via"] == "web-ui" and last["data"]["note"] == "looks fine"
    assert store.list_pending() == [] and store.audit.verify()[0]


def test_csrf_and_origin_required(ui):
    store, port, token = ui
    pend = store.add_pending(store.save_report(report()), "c")
    cookie, csrf, _ = login(port, token)
    assert req(port, "POST", "/decide", {"csrf": "nope", "id": pend["id"], "decision": "approve"}, {"Cookie": cookie})[0] == 403
    assert req(port, "POST", "/decide", {"csrf": csrf, "id": pend["id"], "decision": "approve"},
               {"Cookie": cookie, "Origin": "http://evil.example"})[0] == 403
    assert req(port, "POST", "/decide", {"csrf": csrf, "id": pend["id"], "decision": "approve"})[0] == 403  # no cookie
    assert store.get_approval("@demo/server") is None and len(store.list_pending()) == 1


def test_block_cannot_be_approved(ui):
    store, port, token = ui
    pend = store.add_pending(store.save_report(report(verdict="block", score=0)), "c")
    cookie, csrf, page = login(port, token)
    assert 'value="approve" disabled' in page
    og = {"Cookie": cookie, "Origin": f"http://127.0.0.1:{port}"}
    status, headers, _ = req(port, "POST", "/decide", {"csrf": csrf, "id": pend["id"], "decision": "approve"}, og)
    assert status == 303 and "ok=0" in headers["Location"]
    assert store.get_approval("@demo/server") is None
    events = [json.loads(l)["event"] for l in store.audit.path.read_text(encoding="utf-8").splitlines()]
    assert events[-1] == "approve_refused"
    status, headers, _ = req(port, "POST", "/decide", {"csrf": csrf, "id": pend["id"], "decision": "deny"}, og)
    assert "ok=1" in headers["Location"] and store.get_approval("@demo/server")["via"] == "web-ui"


def test_link_is_one_time_and_origin_required(ui):
    store, port, token = ui
    pend = store.add_pending(store.save_report(report()), "c")
    cookie, csrf, _ = login(port, token)
    assert req(port, "GET", f"/?t={token}")[0] == 403  # second use of the link
    assert req(port, "GET", "/?t=%C3%A9")[0] == 403  # non-ASCII token: refused, not a crash
    assert req(port, "POST", "/decide", {"csrf": csrf, "id": pend["id"], "decision": "approve"}, {"Cookie": cookie})[0] == 403
    assert len(store.list_pending()) == 1
