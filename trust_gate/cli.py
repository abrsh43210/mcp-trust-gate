"""trust-gate command line: the human's side of the gate.

  trust-gate serve                      run the MCP server (stdio)
  trust-gate scan <spec>...             scan packages and store the reports
  trust-gate pending                    list approval requests waiting for you
  trust-gate approve <req_id|scan_id>   approve (interactive terminal only; refused for BLOCK/ERROR verdicts)
  trust-gate deny <req_id|scan_id>
  trust-gate approvals-ui [--port 8765]  approve/deny in a browser (127.0.0.1 only)
  trust-gate audit verify               check the audit hash chain
  trust-gate audit show [-n 20]
  trust-gate report-site [dirs...] [--out docs/index.html]
  trust-gate attest <scan_id> [--out file.json]     signed attestation of a scan
  trust-gate verify-attestation <file> [--key K]    check one (optionally pin the signer)
  trust-gate badge <scan_id> [--out-dir docs/badges] [--link URL]
  trust-gate public-key                             the attestation public key
"""
from __future__ import annotations

import argparse
import json
import sys

from .store import GateError, Store, who


def confirm_human(rep: dict, stdin=None, out=None) -> bool:
    """Approval from the terminal needs a person at an interactive terminal who types the package name.

    This keeps an agent that only has a non-interactive shell tool from approving by running the command
    (see the threat model in the README: an agent that can drive a real TTY or edit the data folder is out of scope)."""
    stdin = stdin or sys.stdin
    out = out or sys.stdout
    if not stdin.isatty():
        print("refused: approve needs an interactive terminal (a person typing), not a script or agent", file=sys.stderr)
        return False
    want = str(rep.get("package") or "")
    out.write(f"Type the package name to approve ({want}): ")
    out.flush()
    return stdin.readline().strip() == want


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(prog="trust-gate", description="MCP Trust Gate")
    ap.add_argument("--home", help="data folder (default ~/.trust-gate or TRUST_GATE_HOME)")
    sub = ap.add_subparsers(dest="cmd", required=True)
    sub.add_parser("serve")
    sc = sub.add_parser("scan")
    sc.add_argument("specs", nargs="+")
    sc.add_argument("--local", action="store_true", help="developer only: no sandbox")
    sub.add_parser("pending")
    for name in ("approve", "deny"):
        p = sub.add_parser(name)
        p.add_argument("id")
        p.add_argument("--note")
    ui = sub.add_parser("approvals-ui", help="local web page to approve or deny pending requests")
    ui.add_argument("--port", type=int, default=8765)
    rs = sub.add_parser("report-site", help="build a single-file HTML page from report folders")
    rs.add_argument("dirs", nargs="*", default=["reports-ci", "reports-local"])
    rs.add_argument("--out", default="docs/index.html")
    at = sub.add_parser("attest", help="signed attestation of a scan result")
    at.add_argument("scan_id")
    at.add_argument("--out")
    va = sub.add_parser("verify-attestation")
    va.add_argument("file")
    va.add_argument("--key", help="base64url Ed25519 public key you trust")
    bd = sub.add_parser("badge", help="SVG badge and markdown for a scan")
    bd.add_argument("scan_id")
    bd.add_argument("--out-dir", default="docs/badges")
    bd.add_argument("--link")
    sub.add_parser("public-key")
    au = sub.add_parser("audit")
    au.add_argument("action", choices=["verify", "show"])
    au.add_argument("-n", type=int, default=20)
    a = ap.parse_args(argv)

    if a.cmd == "serve":
        from .server import create_server

        create_server(Store(a.home)).run()
        return 0
    if a.cmd == "approvals-ui":
        from .webui import serve

        serve(Store(a.home), a.port)
        return 0
    if a.cmd == "verify-attestation":
        from .attest import verify

        doc = json.loads(open(a.file, encoding="utf-8").read())
        ok, detail = verify(doc, a.key)
        b = doc.get("body") or {}
        if ok and not a.key:
            print("SELF-CONSISTENT (signer NOT verified): " + detail)
        else:
            print(("VALID: " if ok else "INVALID: ") + detail)
        print(f"  {(b.get('subject') or {}).get('package')} {(b.get('subject') or {}).get('version')}: "
              f"{(b.get('result') or {}).get('score')} {str((b.get('result') or {}).get('verdict')).upper()}")
        print(f"  public key {(doc.get('publicKey') or {}).get('keyId')}: {(doc.get('publicKey') or {}).get('key')}")
        return 0 if ok else 2
    if a.cmd == "report-site":
        from .site import build

        print(build(a.dirs, a.out))
        return 0
    store = Store(a.home)
    try:
        if a.cmd == "scan":
            from .scan import scan_one
            from .wellknown import WellknownClient

            wk = WellknownClient()
            for s in a.specs:
                rep = scan_one(s, wk, local=a.local)
                sid = store.save_report(rep)
                r = rep["result"]
                print(f"{sid}  {rep['spec']}  v{rep.get('resolved_version')}  tools={rep['tool_count']}  score={r['score']}  {r['verdict'].upper()}")
                for f in rep["findings"]:
                    print(f"    [{f['severity']}] {f['rule']} {f['tool'] or ''}: {f['evidence'][:140]}")
        elif a.cmd == "pending":
            items = store.list_pending()
            if not items:
                print("nothing waiting")
            for p in items:
                print(f"{p['id']}  {p['package']} {p['version']}  score={p['score']} {p['verdict']}  asked by {p['requested_by']} at {p['requested_at']}")
        elif a.cmd in ("approve", "deny"):
            sid = store.resolve_id(a.id)
            rep = store.get_report(sid)
            r = rep.get("result") or {}
            print(f"{rep.get('package')} {rep.get('resolved_version')}: score {r.get('score')}, {str(r.get('verdict')).upper()}, {rep.get('tool_count')} tools")
            if a.cmd == "approve" and not confirm_human(rep):
                print("not approved: confirmation did not match", file=sys.stderr)
                return 1
            rec = store.decide(sid, a.cmd, decided_by=who(), via="cli", note=a.note)
            print(f"{rec['decision']}d by {rec['decided_by']} at {rec['decided_at']}")
        elif a.cmd == "attest":
            from .attest import attest

            doc = attest(store, store.resolve_id(a.scan_id))
            text = json.dumps(doc, indent=2, ensure_ascii=False)
            if a.out:
                open(a.out, "w", encoding="utf-8").write(text + "\n")
                print(f"{a.out}  {doc['body']['subject']['package']}  {doc['body']['result']['score']} "
                      f"{str(doc['body']['result']['verdict']).upper()}  key {doc['publicKey']['keyId']}")
            else:
                print(text)
        elif a.cmd == "badge":
            from .attest import write_badge

            path, md = write_badge(store.get_report(store.resolve_id(a.scan_id)), a.out_dir, a.link)
            print(path)
            print(md)
        elif a.cmd == "public-key":
            from .attest import public_key

            print(json.dumps(public_key(store)))
        elif a.cmd == "audit":
            if a.action == "verify":
                ok, bad, detail = store.audit.verify()
                print(("OK: " if ok else f"BROKEN at line {bad}: ") + detail)
                return 0 if ok else 2
            lines = store.audit.path.read_text(encoding="utf-8").splitlines()[-a.n:] if store.audit.path.exists() else []
            for line in lines:
                r = json.loads(line)
                print(f"#{r['seq']} {r['ts']} {r['event']} {json.dumps(r['data'])[:160]}")
    except GateError as e:
        print(f"refused: {e}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
