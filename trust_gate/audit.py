"""Append-only JSONL audit log with a hash chain: each line carries the previous line's hash."""
from __future__ import annotations

import hashlib
import json
import os
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

GENESIS = "0" * 64


def _canonical(obj: Any) -> bytes:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")


def _hash(record: dict[str, Any]) -> str:
    body = {k: v for k, v in record.items() if k != "hash"}
    return hashlib.sha256(_canonical(body)).hexdigest()


class AuditLog:
    def __init__(self, path: str | os.PathLike):
        self.path = Path(path)

    def _last(self) -> dict[str, Any] | None:
        if not self.path.exists():
            return None
        last = None
        with self.path.open("r", encoding="utf-8") as f:
            for line in f:
                if line.strip():
                    last = line
        return json.loads(last) if last else None

    def append(self, event: str, data: dict[str, Any]) -> dict[str, Any]:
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
        with self.path.open("a", encoding="utf-8") as f:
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
