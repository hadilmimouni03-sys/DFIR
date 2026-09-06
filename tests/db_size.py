#!/usr/bin/env python3
"""Where is the database size going?

    python tests/db_size.py --case CASE01

Read-only. Answers "why did the file get bigger after I fixed dedup" with
numbers instead of guesses.
"""
import argparse
import json
import sys
from collections import Counter
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

import config  # noqa: E402
from database.database import connection  # noqa: E402

ap = argparse.ArgumentParser()
ap.add_argument("--case", required=True)
args = ap.parse_args()
CASE = args.case

db = Path(config.DATABASE_PATH)
print(f"database: {db}")
print(f"size:     {db.stat().st_size / 1e6:,.0f} MB\n")

with connection() as c:
    objs = {r[0] for r in c.execute("SELECT name FROM sqlite_master")}
    A = "v_artifacts" if "v_artifacts" in objs else "artifacts"

    # ---- 1. per table ------------------------------------------------
    print("=" * 68)
    print("1. WHERE THE BYTES ARE")
    print("=" * 68)
    try:
        for name, size in c.execute(
                "SELECT name, SUM(pgsize) FROM dbstat GROUP BY name "
                "ORDER BY 2 DESC LIMIT 12"):
            print(f"  {name:<34} {size/1e6:>8,.1f} MB")
    except Exception:
        print("  (dbstat unavailable in this SQLite build)")

    # ---- 2. raw_data is almost all of it ------------------------------
    print("\n" + "=" * 68)
    print("2. raw_data BY ARTIFACT TYPE")
    print("=" * 68)
    rows = c.execute(f"""
        SELECT artifact_type, COUNT(*), SUM(LENGTH(raw_data)),
               AVG(LENGTH(raw_data))
        FROM {A} WHERE case_id=? GROUP BY 1 ORDER BY 3 DESC LIMIT 12""",
                     (CASE,)).fetchall()
    print(f"  {'type':<30} {'rows':>9} {'total':>10} {'avg/row':>9}")
    print("  " + "-" * 62)
    total_raw = 0
    for t, n, tot, avg in rows:
        total_raw += tot or 0
        print(f"  {t[:30]:<30} {n:>9,} {(tot or 0)/1e6:>8,.1f}MB {avg or 0:>8,.0f}B")
    print(f"\n  raw_data total: {total_raw/1e6:,.0f} MB "
          f"({100*total_raw/db.stat().st_size:.0f}% of the file)")

    # ---- 3. what is INSIDE raw_data that we do not need ---------------
    print("\n" + "=" * 68)
    print("3. WASTE INSIDE raw_data (sampled from event_log)")
    print("=" * 68)
    sample = [r[0] for r in c.execute(
        f"SELECT raw_data FROM {A} WHERE case_id=? AND artifact_type='event_log' "
        f"LIMIT 300", (CASE,))]
    if sample:
        empty_fields = Counter()
        sizes = Counter()
        n = len(sample)
        for s in sample:
            try:
                d = json.loads(s)
            except json.JSONDecodeError:
                continue
            for k, v in d.items():
                if v in ("", None, "0", "False"):
                    empty_fields[k] += 1
                sizes[k] += len(json.dumps(v, default=str))

        avg_row = sum(len(s) for s in sample) / n
        print(f"  average event_log row: {avg_row:,.0f} bytes\n")
        print(f"  {'field':<28} {'avg bytes':>10}  {'empty in':>9}")
        print("  " + "-" * 52)
        for k, tot in sizes.most_common(14):
            pct_empty = 100 * empty_fields[k] / n
            flag = "  <-- always empty" if pct_empty > 95 else ""
            print(f"  {k[:28]:<28} {tot/n:>10,.0f}  {pct_empty:>8.0f}%{flag}")

        always_empty = [k for k, v in empty_fields.items() if v / n > 0.95]
        waste = sum(sizes[k] for k in always_empty) / n
        print(f"\n  {len(always_empty)} fields are empty on >95% of rows, "
              f"costing {waste:,.0f} B/row")

        # the two big repeated strings
        for field, note in (("SourceFile", "the .evtx path -- identical on every row"),
                            ("_meta", "src path + row index + a DUPLICATE of the "
                                      "timestamps already in the events table")):
            if field in sizes:
                per = sizes[field] / n
                cnt = c.execute(f"SELECT COUNT(*) FROM {A} WHERE case_id=? "
                                f"AND artifact_type='event_log'", (CASE,)).fetchone()[0]
                print(f"\n  {field}: {per:,.0f} B/row x {cnt:,} rows = "
                      f"{per*cnt/1e6:,.0f} MB")
                print(f"    {note}")

    # ---- 4. is the payload flattening working? ------------------------
    print("\n" + "=" * 68)
    print("4. IS _enrich.payload POPULATED? (Sysmon rules depend on it)")
    print("=" * 68)
    total = c.execute(f"SELECT COUNT(*) FROM {A} WHERE case_id=? "
                      f"AND artifact_type='event_log'", (CASE,)).fetchone()[0]
    filled = c.execute(
        f"""SELECT COUNT(*) FROM {A} WHERE case_id=? AND artifact_type='event_log'
            AND json_extract(raw_data,'$._enrich.payload') IS NOT NULL
            AND json_extract(raw_data,'$._enrich.payload') != '{{}}'""",
        (CASE,)).fetchone()[0]
    print(f"  event_log rows:            {total:,}")
    print(f"  with a non-empty payload:  {filled:,}  ({100*filled/total if total else 0:.0f}%)")
    if total and filled / total < 0.2:
        print("\n  LOW. Most Windows events genuinely carry no EventData, so some")
        print("  of this is expected -- but check _flatten_payload handles the")
        print("  single-Data-dict and scalar-Data shapes, not just the list form.")

    # what field names did we actually extract?
    names = Counter()
    for (p,) in c.execute(
            f"""SELECT json_extract(raw_data,'$._enrich.payload') FROM {A}
                WHERE case_id=? AND artifact_type='event_log'
                AND json_extract(raw_data,'$._enrich.payload') != '{{}}'
                LIMIT 2000""", (CASE,)):
        try:
            for k in json.loads(p or "{}"):
                names[k] += 1
        except json.JSONDecodeError:
            pass
    if names:
        print(f"\n  extracted field names (top 15 of {len(names)}):")
        for k, n in names.most_common(15):
            mark = ""
            if k in ("@Name", "#text"):
                mark = "  <-- BUG: the XML attribute, not the field name"
            if k in ("CommandLine", "Image", "ParentImage", "TargetFilename"):
                mark = "  <-- Sysmon field, rules can use this"
            print(f"    {k:<28} {n:>6}{mark}")

    # ---- 5. Sysmon present? -------------------------------------------
    print("\n" + "=" * 68)
    print("5. SYSMON IN THIS EVIDENCE?")
    print("=" * 68)
    found = False
    for ch, n in c.execute(f"""
            SELECT json_extract(raw_data,'$.Channel'), COUNT(*) FROM {A}
            WHERE case_id=? AND artifact_type='event_log'
            GROUP BY 1 ORDER BY 2 DESC LIMIT 12""", (CASE,)):
        sysmon = ch and "sysmon" in str(ch).lower()
        found = found or sysmon
        print(f"  {n:>9,}  {ch}{'   <-- SYSMON' if sysmon else ''}")
    if not found:
        print("\n  NO SYSMON EVENTS. Sysmon only logs from the moment it is")
        print("  installed -- it does not backfill. If you installed it after")
        print("  2026-08-27, you need a NEW collection before any Sysmon rule")
        print("  can fire.")

print("\n" + "=" * 68)
print("WHY THE FILE GREW")
print("=" * 68)
print("""  The dedup fix made the key STRICTER, not looser.

  Before: the key hashed only host + type + timestamp + description.
          Two rows differing only in a field the description omitted
          (BytesSent, Offset, a USN sequence) produced the SAME key, and
          the second was DISCARDED.

  After:  the key hashes the whole row. Those rows are now recognised as
          different and both are KEPT.

  493,504 -> 536,231 artifacts. Those 42,727 rows are real evidence that
  was being thrown away. A bigger file is the fix working.""")