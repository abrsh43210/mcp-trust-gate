"""Append-only JSONL audit log with a hash chain: each line carries the previous line's hash.

The chain detects edited, inserted or reordered lines. It has no secret, so it cannot by itself detect
lines cut off the end or a fully rewritten log: signed attestations record the chain head at signing time,
which pins everything up to that point."""
from __future__ import annotations

import hashlib
import json
import os
import sys
from contextlib import contextmanager
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

GENESIS = "0" * 64


def _canonical(obj: Any) -> bytes:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")


def _hash(record: dict[str, Any]) -> str:
    body = {k: v for k, v in record.items() if k != "hash"}
    return hashlib.sha256(_canonical(body)).hexdigest()


@contextmanager
def _locked(path: Path):
    """Exclusive lock on a side file, so the MCP server, the CLI and the approvals page can append at once."""
    path.parent.mkdir(parents=True, exist_ok=True)
    with open(str(path) + ".lock", "a+b") as lf:
        if sys.platform == "win32":
            import msvcrt

            lf.seek(0)
            msvcrt.locking(lf.fileno(), msvcrt.LK_LOCK, 1)
            try:
                yield
            finally:
                lf.seek(0)
                msvcrt.locking(lf.fileno(), msvcrt.LK_UNLCK, 1)
        else:
            import fcntl

            fcntl.flock(lf.fileno(), fcntl.LOCK_EX)
            try:
                yield
            finally:
                fcntl.flock(lf.fileno(), fcntl.LOCK_UN)


class AuditLog:
    def __init__(self, path: str | os.PathLike):
        self.path = Path(path)

    def _last(self) -> dict[str, Any] | None:
        """Last complete record. A torn final line (crash mid-write) is skipped, not fatal; verify() reports it."""
        if not self.path.exists():
            return None
        last = None
        with self.path.open("r", encoding="utf-8") as f:
            for line in f:
                if not line.strip():
                    continue
                try:
                    last = json.loads(line)
                except json.JSONDecodeError:
                    continue
        return last

    def head(self) -> str:
        last = self._last()
        return last["hash"] if last else GENESIS

    def append(self, event: str, data: dict[str, Any]) -> dict[str, Any]:
        with _locked(self.path):
            return self._append(event, data)

    def _append(self, event: str, data: dict[str, Any]) -> dict[str, Any]:
        prev = self._last()
        record = {
            "seq": (prev["seq"] + 1) if prev else 1,
            "ts": datetime.now(timezone.utc).isoformat(timespec="milliseconds"),
            "event": event,
            "data": data,
            "prev_hash": prev["hash"] if prev else GENESIS,
        }
        record["hash"] = _hash(record)
        self.path.parent.mkdir(parents=True, exist_ok=True)
        if self.path.exists() and self.path.stat().st_size:
            with self.path.open("rb") as f:
                f.seek(-1, os.SEEK_END)
                torn = f.read(1) != b"\n"
        else:
            torn = False
        with self.path.open("a", encoding="utf-8", errors="backslashreplace") as f:
            if torn:
                f.write("\n")  # never glue a new record onto a torn line
            f.write(json.dumps(record, ensure_ascii=False, sort_keys=True) + "\n")
        return record

    def verify(self) -> tuple[bool, int | None, str]:
        """(ok, first bad line number or None, reason)."""
        if not self.path.exists():
            return True, None, "empty"
        prev_hash = GENESIS
        seq = 0
        with self.path.open("r", encoding="utf-8") as f:
            for n, line in enumerate(f, start=1):
                if not line.strip():
                    continue
                try:
                    rec = json.loads(line)
                except json.JSONDecodeError:
                    return False, n, "not JSON"
                if rec.get("prev_hash") != prev_hash:
                    return False, n, "prev_hash does not match the line before"
                if rec.get("hash") != _hash(rec):
                    return False, n, "hash does not match the line's content"
                if rec.get("seq") != seq + 1:
                    return False, n, "sequence gap"
                prev_hash, seq = rec["hash"], rec["seq"]
        return True, None, f"{seq} record(s) verified"
