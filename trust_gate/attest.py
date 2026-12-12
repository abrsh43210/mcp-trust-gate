"""Signed scan attestations and SVG badges.

An attestation says: this Trust Gate instance scanned this exact package version, saw this tool surface,
and scored it like this. It is evidence about a scan, not an approval to connect.

Signing follows Wellknown's signed task receipts (docs/receipts), so a key attached to a claimed
Wellknown record can verify it the same way:
  canonical = JSON with keys sorted recursively and no whitespace
  hash      = hex(sha256(canonical))
  signature = base64url(Ed25519(ascii(hash))), no padding

The private key lives in <data dir>/keys/attest_ed25519.pem (created on first use, mode 0600).
It is never printed, returned or written anywhere else.
"""
from __future__ import annotations

import base64
import hashlib
import json
import os
from collections import Counter
from pathlib import Path
from typing import Any

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey

from . import __version__
from .store import GateError, Store, now

ATTESTATION_TYPE = "trust-gate.scan-attestation"
KEY_FILE = "attest_ed25519.pem"


def b64u(b: bytes) -> str:
    return base64.urlsafe_b64encode(b).rstrip(b"=").decode("ascii")


def b64u_decode(s: str) -> bytes:
    return base64.urlsafe_b64decode(s + "=" * (-len(s) % 4))


def canonical(obj: Any) -> bytes:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")


def _key_path(store: Store) -> Path:
    return store.home / "keys" / KEY_FILE


def load_or_create_key(store: Store) -> Ed25519PrivateKey:
    path = _key_path(store)
    if path.exists():
        key = serialization.load_pem_private_key(path.read_bytes(), password=None)
        if not isinstance(key, Ed25519PrivateKey):
            raise GateError(f"{path} is not an Ed25519 key")
        return key
    path.parent.mkdir(parents=True, exist_ok=True)
    try:
        os.chmod(path.parent, 0o700)
    except OSError:
        pass
    key = Ed25519PrivateKey.generate()
    pem = key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption())
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, "wb") as f:
        f.write(pem)
    store.audit.append("attestation_key_created", {"public_key": public_key_info(key.public_key())})
    return key


def public_key_info(pub: Ed25519PublicKey) -> dict[str, str]:
    raw = pub.public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
    return {"alg": "Ed25519", "key": b64u(raw), "keyId": "tg_" + hashlib.sha256(raw).hexdigest()[:16]}


def public_key(store: Store) -> dict[str, str]:
    return public_key_info(load_or_create_key(store).public_key())


def _audit_head(store: Store) -> dict[str, Any]:
    last = store.audit._last()
    return {"seq": last["seq"], "hash": last["hash"]} if last else {"seq": 0, "hash": "0" * 64}


def build_body(store: Store, scan_id: str) -> dict[str, Any]:
    rep = store.get_report(scan_id)
    res = rep.get("result") or {}
    findings = rep.get("findings") or []
    run = rep.get("run") or {}
    beh = rep.get("behaviour")
    return {
        "version": "1",
        "type": ATTESTATION_TYPE,
        "statement": "Trust Gate scanned this package version and recorded this result. This is not an approval to connect.",
        "subject": {
            "spec": rep.get("spec"), "package": rep.get("package"), "version": rep.get("resolved_version"),
            "tool_count": rep.get("tool_count"), "tool_surface_sha256": rep.get("tool_surface_sha256"),
            "wellknown": (rep.get("wellknown") or {}).get("handle"),
        },
        "result": {"score": res.get("score"), "verdict": res.get("verdict"), "counts": res.get("counts")},
        "findings": {
            "total": len(findings),
            "by_rule": dict(sorted(Counter(f.get("rule") for f in findings).items())),
            "items": [{"rule": f.get("rule"), "severity": f.get("severity"), "tool": f.get("tool")} for f in findings],
        },
        "behaviour": ({"offline_same_surface": beh.get("same_surface"), "offline_tools": beh.get("offline_tools"),
                       "network_attempts": len(beh.get("network_attempts") or [])} if beh else None),
        "scanner": {"name": "mcp-trust-gate", "version": __version__},
        "sandbox": {"kind": run.get("sandbox"), "boxlite_version": run.get("boxlite_version"),
                    "image": run.get("image"), "network": run.get("network")},
        "scan": {"scan_id": scan_id, "scanned_at": rep.get("scanned_at")},
        "audit_head": _audit_head(store),
        "issued_at": now(),
    }


def sign_body(key: Ed25519PrivateKey, body: dict[str, Any]) -> dict[str, Any]:
    digest = hashlib.sha256(canonical(body)).hexdigest()
    return {"body": body, "hash": digest, "signature": b64u(key.sign(digest.encode("ascii"))),
            "publicKey": public_key_info(key.public_key())}


def attest(store: Store, scan_id: str) -> dict[str, Any]:
    key = load_or_create_key(store)
    doc = sign_body(key, build_body(store, scan_id))
    store.audit.append("attestation_issued", {"scan_id": scan_id, "hash": doc["hash"], "keyId": doc["publicKey"]["keyId"],
                                              "verdict": doc["body"]["result"]["verdict"]})
    return doc


def verify(doc: dict[str, Any], trusted_key: str | None = None) -> tuple[bool, str]:
    """Check hash and signature. Pass trusted_key (base64url) to also pin who signed it."""
    try:
        body, sig, pk = doc["body"], doc["signature"], doc["publicKey"]
        if pk.get("alg") != "Ed25519":
            return False, "unsupported algorithm"
        digest = hashlib.sha256(canonical(body)).hexdigest()
        if digest != doc.get("hash"):
            return False, "hash does not match the body (the attestation was changed)"
        key_b64 = trusted_key or pk["key"]
        if trusted_key and trusted_key != pk["key"]:
            return False, "signed by a different key than the one you trust"
        Ed25519PublicKey.from_public_bytes(b64u_decode(key_b64)).verify(b64u_decode(sig), digest.encode("ascii"))
    except InvalidSignature:
        return False, "signature does not verify"
    except (KeyError, TypeError, ValueError) as e:
        return False, f"malformed attestation: {e}"
    who = "the pinned key" if trusted_key else f"the key inside it ({pk.get('keyId')}); pin it with --key to check who signed"
    return True, f"signature valid, made by {who}"


# --- badges ---------------------------------------------------------------------------
BADGE_COLORS = {"safe": "#1a7f37", "review": "#9a6700", "block": "#cf222e", "error": "#57606a"}


def _w(text: str) -> int:
    return int(len(text) * 6.6 + 12)


def badge_svg(score: Any, verdict: str | None) -> str:
    from html import escape

    label = "Trust Gate"
    v = (verdict or "unknown").lower()
    value = f"{score} {v.upper()}" if score is not None else v.upper()
    color = BADGE_COLORS.get(v, "#57606a")
    lw, vw = _w(label), _w(value)
    total = lw + vw
    l, val = escape(label), escape(value)
    note = escape("automated scan result, not an endorsement")
    return (f'<svg xmlns="http://www.w3.org/2000/svg" width="{total}" height="20" role="img" aria-label="{l}: {val} ({note})">'
            f'<title>{l}: {val} ({note})</title><clipPath id="r"><rect width="{total}" height="20" rx="3" fill="#fff"/></clipPath>'
            f'<g clip-path="url(#r)"><rect width="{lw}" height="20" fill="#555"/><rect x="{lw}" width="{vw}" height="20" fill="{color}"/></g>'
            f'<g fill="#fff" text-anchor="middle" font-family="Verdana,Geneva,DejaVu Sans,sans-serif" font-size="11">'
            f'<text x="{lw / 2}" y="14">{l}</text><text x="{lw + vw / 2}" y="14">{val}</text></g></svg>')


def slug(package: str | None) -> str:
    import re

    return re.sub(r"[^a-z0-9]+", "-", (package or "server").lower()).strip("-")


def write_badge(rep: dict[str, Any], out_dir: str | Path, link: str | None = None) -> tuple[Path, str]:
    res = rep.get("result") or {}
    out = Path(out_dir) / f"{slug(rep.get('package') or rep.get('spec'))}.svg"
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(badge_svg(res.get("score"), res.get("verdict")), encoding="utf-8")
    alt = f"Trust Gate automated scan: {res.get('score')} {str(res.get('verdict')).upper()}"
    md = f"[![{alt}]({out.as_posix()})]({link})" if link else f"![{alt}]({out.as_posix()})"
    return out, md
