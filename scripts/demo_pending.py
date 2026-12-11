"""Fill a throwaway Trust Gate home with pending requests from saved reports (for demos and screenshots).

  python scripts/demo_pending.py <home> reports-ci/*.json
"""
import json
import sys

from trust_gate.store import Store

store = Store(sys.argv[1])
for path in sys.argv[2:]:
    rep = json.load(open(path, encoding="utf-8"))
    if "result" in rep:
        print(store.add_pending(store.save_report(rep), "demo")["id"], rep.get("package"))
