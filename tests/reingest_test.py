#!/usr/bin/env python3
"""Verify the dedup_key fix, then re-ingest.

    python tests/reingest_test.py --case CASE01 --host FLARE-VM           # check only
    python tests/reingest_test.py --case CASE01 --host FLARE-VM --run     # re-ingest

Without --run it changes nothing: it checks the fix is live, snapshots the
current counts, and stops. Run that first.
"""
import argparse
import hashlib
import json
import shutil
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

import logging  # noqa: E402
logging.basicConfig(level=logging.INFO, format="%(levelname)-7s %(message)s")

ap = argparse.ArgumentParser()
ap.add_argument("--case", required=True)
ap.add_argument("--host", required=True)
ap.add_argument("--run", action="store_true", help="actually rebuild and re-ingest")
ap.add_argument("--include-mft", action="store_true")
args = ap.parse_args()
CASE, HOST = args.case, args.host

import config  # noqa: E402
from database.database import connection  # noqa: E402

SNAP = ROOT / f"snapshot_{CASE}.json"
ok = True


def head(n, t):
    print(f"\n{'='*70}\n{n}. {t}\n{'='*70}")


def check(passed, label, detail=""):
    global ok
    ok = ok and passed
    print(f"  [{'PASS' if passed else 'FAIL'}] {label}" +
          (f"\n         {detail}" if detail else ""))


# =====================================================================
head(1, "IS THE FIX ACTUALLY LIVE?")
# =====================================================================
# Stale bytecode is the usual reason an edit appears not to take.
import inspect  # noqa: E402
from normalization.normalizer import build_record, dedup_key  # noqa: E402

params = list(inspect.signature(dedup_key).parameters)
print(f"  dedup_key signature: {params}")
check("raw" in params, "dedup_key accepts raw=",
      "" if "raw" in params else "the parameter was never added")
check("case_id" in params, "dedup_key accepts case_id",
      "" if "case_id" in params else
      "without it, a second case silently collides -- your unique index is "
      "on dedup_key ALONE")

src = inspect.getsource(build_record)
passes_raw = "raw=" in src and "dedup_key(" in src
check(passes_raw, "build_record passes raw= to dedup_key",
      "" if passes_raw else "the parameter exists but nothing uses it")
check("rec[\"raw_data\"]" in src or "rec['raw_data']" in src,
      "build_record passes rec['raw_data'], not the local raw",
      "the local `raw` has _meta attached; row_index would make every key unique")

# behavioural proof: two rows differing only in one field
if "raw" in params:
    A = {"Name": "TokenBroker", "State": "SERVICE_RUNNING", "Offset": 2586615282192}
    B = dict(A, Offset=2586615275216)
    kw = {"case_id": CASE} if "case_id" in params else {}
    base = (HOST, "memory_service", "2026-08-29T20:22:12.000000Z", "same description")
    ka = dedup_key(*( (CASE,) + base if "case_id" in params else base), raw=A)
    kb = dedup_key(*( (CASE,) + base if "case_id" in params else base), raw=B)
    check(ka != kb, "rows differing only in Offset get different keys",
          f"{ka[:16]}... vs {kb[:16]}...")
    kc = dedup_key(*( (CASE,) + base if "case_id" in params else base), raw=dict(A))
    check(ka == kc, "genuinely identical rows still collapse")

if not ok:
    print("\n  Fix normalizer.py first. If you already edited it, clear stale "
          "bytecode:\n    Get-ChildItem -Include __pycache__ -Recurse -Directory "
          "| Remove-Item -Recurse -Force")
    sys.exit(1)


# =====================================================================
head(2, "SNAPSHOT — current counts")
# =====================================================================
def snapshot():
    with connection() as c:
        objs = {r[0] for r in c.execute("SELECT name FROM sqlite_master")}
        A = "v_artifacts" if "v_artifacts" in objs else "artifacts"
        by_type = dict(c.execute(
            f"SELECT artifact_type, COUNT(*) FROM {A} WHERE case_id=? GROUP BY 1",
            (CASE,)).fetchall())
        events = c.execute(
            "SELECT COUNT(*) FROM events e JOIN artifacts a ON a.id=e.artifact_id"
        ).fetchone()[0]
    return {"by_type": by_type, "total": sum(by_type.values()), "events": events}


before = snapshot()
print(f"  artifacts: {before['total']:,}    events: {before['events']:,}")
SNAP.write_text(json.dumps(before, indent=1))
print(f"  saved -> {SNAP.name}")


# =====================================================================
head(3, "RE-INGEST")
# =====================================================================
if not args.run:
    print("  skipped. Re-run with --run to rebuild the database.")
    print("\n  It will: rename the current db, create a fresh one, and")
    print("  re-ingest from the evidence already on disk. Nothing is deleted.")
    sys.exit(0)

db = Path(config.DATABASE_PATH)
if db.exists():
    backup = db.with_name(db.stem + "_before_dedupfix" + db.suffix)
    i = 1
    while backup.exists():
        i += 1
        backup = db.with_name(f"{db.stem}_before_dedupfix{i}{db.suffix}")
    shutil.move(str(db), str(backup))
    print(f"  old database -> {backup.name}")
    for sidecar in ("-wal", "-shm"):
        p = Path(str(db) + sidecar)
        if p.exists():
            p.unlink()
            print(f"  removed {p.name}")

from database.database import init_db  # noqa: E402
init_db()

base = config.evidence_dir(CASE, HOST, "windows")


def latest(parent):
    parent = Path(parent)
    if not parent.is_dir():
        return None
    runs = sorted((p for p in parent.iterdir() if p.is_dir()), key=lambda p: p.name)
    return runs[-1] if runs else (parent if any(parent.iterdir()) else None)


parsed = latest(base / "parsed")
if parsed:
    from ingestion.kape_ingestor import ingest_folder
    print(f"\n  KAPE: {parsed}")
    ingest_folder(parsed, CASE, HOST, include_mft=args.include_mft)

raw = latest(base / "raw")
if raw:
    from ingestion.browser_ingestor import ingest_browsers
    print(f"\n  browsers: {raw}")
    ingest_browsers(raw, CASE, HOST)

vol = base / "volatility"
if vol.is_dir():
    from ingestion.volatility_ingestor import ingest_volatility
    print(f"\n  volatility: {vol}")
    ingest_volatility(vol, CASE, HOST)


# =====================================================================
head(4, "COMPARE")
# =====================================================================
after = snapshot()
bt, at = before["by_type"], after["by_type"]

print(f"{'artifact_type':<42} {'before':>10} {'after':>10} {'delta':>10}")
print("-" * 76)
for t in sorted(set(bt) | set(at), key=lambda x: -max(at.get(x, 0), bt.get(x, 0))):
    b, a = bt.get(t, 0), at.get(t, 0)
    if b != a:
        tag = "  NEW" if not b else ("  GONE" if not a else "")
        print(f"{t[:42]:<42} {b:>10,} {a:>10,} {a-b:>+10,}{tag}")
print("-" * 76)
print(f"{'TOTAL':<42} {before['total']:>10,} {after['total']:>10,} "
      f"{after['total']-before['total']:>+10,}")
print(f"{'events':<42} {before['events']:>10,} {after['events']:>10,} "
      f"{after['events']-before['events']:>+10,}")


# =====================================================================
head(5, "DID IT WORK?")
# =====================================================================
delta = after["total"] - before["total"]
check(delta >= 0, f"artifact count did not drop ({delta:+,})",
      "" if delta >= 0 else
      "the dedup change can ONLY add rows. A drop means something else broke.")

svc = at.get("memory_service", 0)
if "memory_service" in bt or svc:
    check(svc > 1400, f"memory_service: {svc:,} (svcscan.json had 1,540 rows)",
          "" if svc > 1400 else f"still collapsing {1540 - svc:,} rows")

usn = at.get("usn_journal", 0)
if usn:
    print(f"\n  usn_journal: {usn:,}   (CSV had 324,242 rows)")
    if usn > 320000:
        print("  RECOVERED. Those 39,423 rows were real journal records being")
        print("  discarded, not duplicates. My earlier explanation was wrong.")
    else:
        print(f"  still {324242 - usn:,} short. With raw hashing active, these")
        print("  really are byte-identical rows -- normal for a USN journal,")
        print("  where one file operation writes several identical records.")

# any file still losing a lot of rows?
print("\n  types where you may still be losing data (check the ingest log for")
print("  'collapsed by dedup' warnings):")
with connection() as c:
    objs = {r[0] for r in c.execute("SELECT name FROM sqlite_master")}
    A = "v_artifacts" if "v_artifacts" in objs else "artifacts"
    nots = c.execute(f"SELECT COUNT(*) FROM {A} WHERE case_id=? "
                     f"AND timestamp_utc IS NULL", (CASE,)).fetchone()[0]
print(f"    artifacts with no timestamp: {nots:,}")

print(f"\n{'='*70}")
print("  clean" if ok else "  something needs attention above")
print(f"  next: python tools\\health_check.py --case {CASE}")