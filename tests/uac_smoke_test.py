#!/usr/bin/env python3
"""End-to-end Linux test against synthetic UAC evidence with known ground truth.

    python tools/uac_smoke_test.py
"""
import logging
import shutil
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

import config  # noqa: E402

CASE, HOST = "UAC-SMOKE", "srv01"

EXPECTED = {
    "MDL-0001": "/etc/ld.so.preload present",
    "MDL-0002": "cron job piping curl to bash",
    "MDL-0003": "systemd unit executing from /dev/shm",
    "MDL-0004": "history clearing / shadow access / curl|bash",
    "MDL-0005": "SUID binary in /tmp",
    "MDL-0006": "attacker key in root's authorized_keys",
    "MDL-0007": "second account with uid 0",
    "MDL-0008": "successful root SSH login",
}

BENIGN = [("ssh.service", "MDL-0003"), ("jdoe@laptop", "MDL-0006"),
          ("run-parts", "MDL-0002"), ("git status", "MDL-0004"),
          ("/usr/bin/sudo", "MDL-0005"), ("jdoe uid=1000", "MDL-0007")]

CHECKS = []


def check(label, ok, detail=""):
    CHECKS.append((label, bool(ok)))
    print(f"  [{'PASS' if ok else 'FAIL'}] {label}" + (f"  -- {detail}" if detail else ""))


def main():
    logging.basicConfig(level=logging.WARNING, format="%(levelname)s %(message)s")
    tmp = Path(tempfile.mkdtemp(prefix="uac_smoke_"))
    config.DATABASE_PATH = tmp / "smoke.db"

    from tools.make_test_uac import build
    evidence = build(tmp / "collection")

    from database.database import connection, init_db, stats
    from detection import engine
    from ingestion.uac_ingestor import ingest_uac
    from mitre import attack_mapper
    from timeline.timeline_builder import LAYERS, get_timeline

    print("\n=== ingest ===")
    init_db()
    result = ingest_uac(evidence, CASE, HOST)
    s = stats(CASE)
    print(f"  {result['files']} files -> {s['artifacts']} artifacts, {s['events']} events")

    print("\n=== parsing correctness ===")
    with connection() as c:
        q = lambda sql, p=(): c.execute(sql, p).fetchall()

        types = {t for t, _ in s["by_type"]}
        for t in ("file_entry", "auth_log", "shell_history", "cron_job",
                  "systemd_unit", "ssh_authorized_key", "user_account",
                  "process", "network_connection"):
            check(f"artifact type '{t}' produced", t in types)

        # bodyfile: MACB means several events per file
        n = q("""SELECT COUNT(*) FROM events e JOIN artifacts a ON a.id=e.artifact_id
                 WHERE a.artifact_type='file_entry'""")[0][0]
        files = q("SELECT COUNT(*) FROM artifacts WHERE artifact_type='file_entry'")[0][0]
        check("bodyfile yields multiple timestamps per file", n > files * 2,
              f"{n} events from {files} files")

        # syslog has no year: it must come from the log's mtime, not today
        ts = q("""SELECT MIN(timestamp_utc) FROM artifacts
                  WHERE case_id=? AND artifact_type='auth_log'""", (CASE,))[0][0]
        check("syslog year inferred, not defaulted to now",
              ts and ts.startswith("2026-03-14"), f"got {ts}")

        # user attribution must not pick up the analyst's own home directory
        users = {u for (u,) in q("""SELECT DISTINCT json_extract(raw_data,'$.user')
                                    FROM artifacts WHERE artifact_type='ssh_authorized_key'""")}
        check("ssh key owners resolved from the collection path",
              users == {"root", "jdoe"}, f"got {users}")

        # commands without HISTTIMEFORMAT have no event but are still stored
        no_ts = q("""SELECT COUNT(*) FROM artifacts WHERE case_id=?
                     AND artifact_type='shell_history' AND timestamp_utc IS NULL""",
                  (CASE,))[0][0]
        check("timestamp-less history is kept and counted, not dropped",
              no_ts > 0, f"{no_ts} commands with no HISTTIMEFORMAT")

        check("/proc churn classified as noise",
              q("SELECT COUNT(*) FROM artifacts WHERE is_noise=1")[0][0] > 0)

    print("\n=== detection ===")
    fired = engine.run(CASE)
    for rid, what in EXPECTED.items():
        check(f"{rid} fired ({what})", fired.get(rid, 0) > 0, f"{fired.get(rid,0)} hits")

    print("\n=== false positives ===")
    with connection() as c:
        for benign, rule in BENIGN:
            n = c.execute("""SELECT COUNT(*) FROM detections d
                             JOIN artifacts a ON a.id=d.artifact_id
                             WHERE d.rule_id=? AND a.description LIKE ?""",
                          (rule, f"%{benign}%")).fetchone()[0]
            check(f"{rule} does not fire on benign {benign}", n == 0, f"{n} hits")

    print("\n=== timeline + ATT&CK ===")
    for layer in ("execution", "persistence", "files", "logs", "live"):
        rows = get_timeline(CASE, layer=layer)
        check(f"layer '{layer}' is populated", len(rows) > 0, f"{len(rows)} rows")

    det = attack_mapper.detected(CASE)
    check("ATT&CK techniques mapped from Linux rules", len(det) >= 8,
          f"{len(det)} techniques")
    named = [t for t in det if attack_mapper.name(t) != t]
    check("every mapped technique has a name", len(named) == len(det),
          f"{len(det)-len(named)} unnamed")

    failed = [n for n, ok in CHECKS if not ok]
    print(f"\n{'='*66}\n{len(CHECKS)-len(failed)}/{len(CHECKS)} checks passed")
    if failed:
        print("FAILED: " + "; ".join(failed))
        print(f"artifacts kept in {tmp}")
    else:
        shutil.rmtree(tmp, ignore_errors=True)
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
