# tests/svcscan_test2.py
import json, sys
from collections import defaultdict, Counter
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from config import evidence_dir
from normalization.normalizer import build_record
from normalization.specs import VOL_SPECS

f = evidence_dir("CASE01", "FLARE-VM", "windows") / "volatility" / "svcscan.json"
rows = json.loads(f.read_text(encoding="utf-8"))
spec = VOL_SPECS["svcscan"]

buckets = defaultdict(list)
for i, r in enumerate(rows):
    rec = {"artifact_type": spec["type"], "source": "memory", "host": "FLARE-VM",
           "timestamps": [("acquired", "2026-08-29 20:22:12.000000")],
           "description": spec["desc"](r), "raw_data": dict(r)}
    buckets[build_record(rec, f, i, 0, "CASE01")["dedup_key"]].append(r)

groups = [v for v in buckets.values() if len(v) > 1]
print(f"{len(rows)} rows -> {len(buckets)} unique, {len(groups)} collision groups")
print(f"group sizes: {Counter(len(g) for g in groups).most_common()}\n")

identical = differing = 0
for g in groups:
    a, b = g[0], g[1]
    diff = {k for k in set(a) | set(b) if a.get(k) != b.get(k)}
    if diff:
        differing += 1
        if differing <= 3:
            print(f"  {len(g)} rows differ in {diff}  <- BUG, should not collapse")
            print(f"     Name={a.get('Name')}  PID={a.get('PID')}")
    else:
        identical += 1
print(f"\n  groups that are byte-identical: {identical}  (collapse correct)")
print(f"  groups with differing fields:   {differing}  (collapse WRONG)")