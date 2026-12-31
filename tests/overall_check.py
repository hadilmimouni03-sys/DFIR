#!/usr/bin/env python3
"""MiniDFIR health check.

    python tests/overall_check.py --case CASE01

Verifies the fixes landed and the database is sane. Read-only: never writes,
never deletes. Every check prints what it found so you can judge borderline
results yourself rather than trusting a PASS.
"""
import argparse
import json
import re
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from database.database import connection  # noqa: E402

PASS, WARN, FAIL, INFO = "PASS", "WARN", "FAIL", "    "
counts = {PASS: 0, WARN: 0, FAIL: 0}


def check(status, label, detail=""):
    if status in counts:
        counts[status] += 1
    print(f"  [{status:^4}] {label}" + (f"\n           {detail}" if detail else ""))


def section(title):
    print(f"\n{'='*74}\n{title}\n{'='*74}")


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--case", required=True)
    ap.add_argument("--host", default=None, help="optional: scope to one host")
    args = ap.parse_args()
    case = args.case

    with connection() as c:
        # views exist? (normalised schema) or query tables directly (wide schema)
        objs = {r[0] for r in c.execute("SELECT name FROM sqlite_master")}
        A = "v_artifacts" if "v_artifacts" in objs else "artifacts"
        T = "v_timeline" if "v_timeline" in objs else None
        q = lambda sql, p=(): c.execute(sql, p).fetchall()
        one = lambda sql, p=(): c.execute(sql, p).fetchone()

        host_sql = " AND host = ?" if args.host else ""
        hp = (args.host,) if args.host else ()

        # ==============================================================
        section("0. STRUCTURE")
        for t in ("evidence", "artifacts", "events", "detections"):
            check(PASS if t in objs else FAIL, f"table {t}")
        check(PASS if one("PRAGMA foreign_keys")[0] == 1 else FAIL,
              "PRAGMA foreign_keys is ON",
              "without it every ON DELETE CASCADE is a silent no-op")
        print(f"  [{INFO}] querying via: {A}")

        n_art = one(f"SELECT COUNT(*) FROM {A} WHERE case_id=?{host_sql}",
                    (case, *hp))[0]
        if not n_art:
            check(FAIL, f"case '{case}' has no artifacts", "wrong --case?")
            return 1

        # ==============================================================
        section("1. FIX A — the \\services\\ branch is gone")

        svc_bad = q(f"""SELECT json_extract(raw_data,'$.KeyPath'), COUNT(*)
                        FROM {A} WHERE case_id=? AND artifact_type='service'
                          AND (LOWER(json_extract(raw_data,'$.KeyPath')) LIKE '%tcpip%'
                            OR LOWER(json_extract(raw_data,'$.KeyPath')) LIKE '%\\bam\\%'
                            OR LOWER(json_extract(raw_data,'$.KeyPath')) LIKE '%lanmanserver%')
                        GROUP BY 1""", (case,))
        n_bad = sum(n for _, n in svc_bad)
        check(PASS if n_bad == 0 else FAIL,
              "no Tcpip / BAM / LanmanServer rows typed 'service'",
              f"{n_bad} still misclassified" if n_bad else "was 76 before the fix")
        for k, n in svc_bad[:5]:
            print(f"           {n:>4}  {k}")

        # BAM should exist once, not twice
        bam = one(f"""SELECT COUNT(*) FROM {A} WHERE case_id=?
                      AND artifact_type='bam_execution'""", (case,))[0]
        bam_dupe = one(f"""SELECT COUNT(*) FROM {A} WHERE case_id=?
                           AND artifact_type='service'
                           AND LOWER(json_extract(raw_data,'$.KeyPath')) LIKE '%\\bam\\%'""",
                       (case,))[0]
        check(PASS if bam_dupe == 0 else FAIL,
              f"BAM records exist once ({bam} as bam_execution)",
              f"{bam_dupe} duplicates still typed 'service'" if bam_dupe else "")

        # ==============================================================
        section("2. FIX B — the Services plugin has a spec")

        svc = one(f"""SELECT COUNT(*) FROM {A} WHERE case_id=?
                      AND artifact_type='service'""", (case,))[0]
        check(PASS if svc > 300 else (WARN if svc else FAIL),
              f"artifact_type 'service' = {svc}",
              "expected ~763 real services" if svc < 300 else "")

        leftover = q(f"""SELECT artifact_type, COUNT(*) FROM {A} WHERE case_id=?
                         AND artifact_type LIKE '%services__%' GROUP BY 1""", (case,))
        check(PASS if not leftover else FAIL,
              "generic 'services__c_windows_...' type is gone",
              str(leftover) if leftover else "")

        # services must carry the fields MDF-0005 reads
        withimg = one(f"""SELECT COUNT(*) FROM {A} WHERE case_id=?
                          AND artifact_type='service'
                          AND json_extract(raw_data,'$.ImagePath') IS NOT NULL""",
                      (case,))[0]
        check(PASS if withimg > 0 else FAIL,
              f"{withimg} service rows expose raw_data.ImagePath",
              "" if withimg else "MDF-0005 cannot fire without it")
        withdll = one(f"""SELECT COUNT(*) FROM {A} WHERE case_id=?
                          AND artifact_type='service'
                          AND json_extract(raw_data,'$.ServiceDLL') IS NOT NULL
                          AND json_extract(raw_data,'$.ServiceDLL') != ''""", (case,))[0]
        print(f"  [{INFO}] {withdll} services have a ServiceDLL (svchost-hosted)")
        for d, in q(f"""SELECT description FROM {A} WHERE case_id=?
                        AND artifact_type='service' LIMIT 3""", (case,)):
            print(f"           {d[:100]}")

        # ==============================================================
        section("3. FIX C — dedup key hashes the whole row")

        srum = q(f"""SELECT artifact_type, COUNT(*) FROM {A} WHERE case_id=?
                     AND artifact_type LIKE '%srum%' GROUP BY 1 ORDER BY 2 DESC""",
                 (case,))
        for t, n in srum:
            print(f"  [{INFO}] {t:<44} {n:,}")
        appres = next((n for t, n in srum if "appresource" in t.lower()), 0)
        check(PASS if appres > 24000 else (WARN if appres else INFO),
              f"SRUM AppResourceUseInfo = {appres:,}",
              "was 15,606 of 25,991 rows (40% lost). Expect ~25,991 now."
              if appres < 24000 else "recovered from 15,606")

        # dedup keys must be unique and full-length
        klen = q(f"SELECT DISTINCT LENGTH(dedup_key) FROM artifacts LIMIT 5")
        check(PASS if klen and all(l[0] in (40, 64) for l in klen) else WARN,
              f"dedup_key lengths: {[l[0] for l in klen]}",
              "40 = sha1, 64 = sha256")
        dupes = one("""SELECT COUNT(*) FROM (SELECT dedup_key FROM artifacts
                       GROUP BY dedup_key HAVING COUNT(*) > 1)""")[0]
        check(PASS if dupes == 0 else FAIL, "dedup_key is unique",
              f"{dupes} duplicated keys" if dupes else "")

        # ==============================================================
        section("4. FIX D — unparsed_ prefix")

        unparsed = q(f"""SELECT artifact_type, COUNT(*) FROM {A} WHERE case_id=?
                         AND artifact_type LIKE 'unparsed_%'
                         GROUP BY 1 ORDER BY 2 DESC""", (case,))
        check(PASS if unparsed else WARN,
              f"{len(unparsed)} unparsed artifact types (your spec backlog)",
              "" if unparsed else "none found -- everything has a spec, "
              "or the unparsed_ prefix was not applied")
        for t, n in unparsed[:12]:
            print(f"           {n:>7,}  {t}")

        # no unparsed_ type may collide with a LAYERS prefix
        try:
            from timeline.timeline_builder import LAYERS
            routed = {p for types in LAYERS.values() for p in types}
            bad = [t for t, _ in unparsed if any(t.startswith(p) for p in routed)]
            check(PASS if not bad else FAIL,
                  "no unparsed type accidentally matches a timeline layer",
                  str(bad) if bad else "")
            # and every routed prefix should actually be produced
            produced = {t for t, in q(f"SELECT DISTINCT artifact_type FROM {A} WHERE case_id=?",
                                      (case,))}
            phantom = [p for p in routed
                       if not any(t.startswith(p) for t in produced)]
            check(WARN if phantom else PASS,
                  "every LAYERS prefix has data behind it",
                  f"empty layers reference: {sorted(phantom)}" if phantom else "")
        except ImportError:
            check(WARN, "could not import LAYERS")

        # ==============================================================
        section("5. DATA HEALTH")

        n_evt = one(f"""SELECT COUNT(*) FROM events e JOIN artifacts a
                        ON a.id=e.artifact_id WHERE a.case_id=?""", (case,))[0] \
            if T is None else one(f"SELECT COUNT(*) FROM {T} WHERE case_id=?", (case,))[0]
        print(f"  [{INFO}] artifacts: {n_art:,}   events: {n_evt:,}   "
              f"ratio: {n_evt/n_art:.2f}")
        check(PASS if n_evt > n_art else WARN, "events exceed artifacts",
              "" if n_evt > n_art else "ratio <= 1 means multi-timestamp "
              "artifacts are not fanning out")

        nots = one(f"""SELECT COUNT(*) FROM {A} WHERE case_id=?
                       AND timestamp_utc IS NULL""", (case,))[0]
        pct = 100 * nots / n_art
        check(PASS if pct < 5 else WARN,
              f"artifacts with no timestamp: {nots:,} ({pct:.1f}%)",
              "" if pct < 5 else "these never reach the timeline; "
              "check GENERIC_TS in specs.py")
        if nots:
            for t, n in q(f"""SELECT artifact_type, COUNT(*) c FROM {A}
                              WHERE case_id=? AND timestamp_utc IS NULL
                              GROUP BY 1 ORDER BY c DESC LIMIT 5""", (case,)):
                print(f"           {n:>6,}  {t}")

        noise = one(f"SELECT COUNT(*) FROM {A} WHERE case_id=? AND is_noise=1",
                    (case,))[0]
        npct = 100 * noise / n_art
        check(PASS if npct < 50 else FAIL,
              f"noise: {noise:,} ({npct:.1f}%)",
              "" if npct < 50 else "over-broad NOISE_PATTERNS empties "
              "the default timeline")

        orph = one("""SELECT COUNT(*) FROM artifacts a LEFT JOIN evidence e
                      ON e.source_id=a.source_id WHERE e.source_id IS NULL""")[0]
        check(PASS if orph == 0 else FAIL, "every artifact joins to evidence",
              f"{orph} orphans")

        # ==============================================================
        section("6. TIMESTAMPS")

        src = T or "events e JOIN artifacts a ON a.id=e.artifact_id"
        col = "ts_utc"
        where = "case_id=?" if T else "a.case_id=?"
        lo, hi = one(f"SELECT MIN({col}), MAX({col}) FROM {src} WHERE {where}",
                     (case,))
        print(f"  [{INFO}] span: {lo}  ..  {hi}")
        old = one(f"SELECT COUNT(*) FROM {src} WHERE {where} AND {col} < '1990'",
                  (case,))[0]
        check(PASS if old == 0 else WARN, "no pre-1990 timestamps",
              f"{old} rows -- epoch-zero leaking through" if old else "")
        fut = one(f"""SELECT COUNT(*) FROM {src} WHERE {where}
                      AND {col} > strftime('%Y-%m-%dT%H:%M:%SZ','now','+2 days')""",
                  (case,))[0]
        check(PASS if fut == 0 else WARN, "no far-future timestamps",
              f"{fut} rows -- timestomping, or a parse bug" if fut else "")

        print("  [    ] earliest 5 events (sanity-check anything suspicious):")
        for row in q(f"""SELECT {col}, {'artifact_type' if T else 'a.artifact_type'},
                                {'description' if T else 'a.description'}
                         FROM {src} WHERE {where} ORDER BY {col} LIMIT 5""", (case,)):
            print(f"           {row[0]}  {row[1]:<22} {str(row[2])[:60]}")

        # ==============================================================
        section("7. DETECTION")

        n_det = one("""SELECT COUNT(*) FROM detections d JOIN artifacts a
                       ON a.id=d.artifact_id WHERE a.case_id=?""", (case,))[0] \
            if "case_id" not in {r[1] for r in q("PRAGMA table_info(detections)")} \
            else one("SELECT COUNT(*) FROM detections WHERE case_id=?", (case,))[0]
        check(PASS if n_det else WARN, f"{n_det} detections",
              "" if n_det else "a FLARE-VM should produce hits; "
              "zero suggests rules are not firing")

        if n_det:
            rows = q("""SELECT d.rule_id, d.severity, COUNT(*) FROM detections d
                        JOIN artifacts a ON a.id=d.artifact_id
                        WHERE a.case_id=? GROUP BY 1,2 ORDER BY 3 DESC""", (case,))
            for rid, sev, n in rows[:15]:
                print(f"           {rid:<12} {sev:<9} {n:>5}")

            fired = {r[0] for r in rows}
            try:
                from detection.engine import validate_rules
                allr = {r["id"] for r in validate_rules()}
                silent = sorted(allr - fired)
                print(f"  [{INFO}] rules that fired: {len(fired)}/{len(allr)}")
                if silent:
                    print(f"           silent: {', '.join(silent)}")
                check(PASS if "MDF-0005" in fired else WARN,
                      "MDF-0005 (service persistence) fired",
                      "" if "MDF-0005" in fired else "silent -- either no "
                      "service has a non-standard ImagePath, or the scope is wrong")
            except Exception as e:
                check(WARN, "could not validate rules", str(e)[:80])

        # ==============================================================
        section("SUMMARY")
        print(f"  PASS {counts[PASS]}   WARN {counts[WARN]}   FAIL {counts[FAIL]}")
        if counts[FAIL]:
            print("\n  FAILures are real problems. Fix before analysing.")
        elif counts[WARN]:
            print("\n  No failures. Read the WARNings and decide if they're expected.")
        else:
            print("\n  Clean.")
    return 1 if counts[FAIL] else 0


if __name__ == "__main__":
    sys.exit(main())