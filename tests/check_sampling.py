#!/usr/bin/env python3
"""Does LIMIT 400 see any Sysmon rows?

    python tools/check_sampling.py

WHY THIS MATTERS
----------------
verify() in sigma_translator and check_fields() in engine both decide whether
a rule's fields exist by SAMPLING 400 rows:

    SELECT raw_data FROM v_artifacts
    WHERE case_id=? AND artifact_type LIKE ? LIMIT 400

LIMIT with no ORDER BY returns rows in insertion order. event_log was ingested
one .evtx channel at a time -- Application, GroupPolicy, Security, then
eventually Sysmon. If Sysmon lands past row 400, the sample contains none of
it, every raw_data._enrich.payload.* field looks ABSENT, and 13 of the 15
LOGSOURCES entries get rejected as unverifiable.

The rules would be correct. The verification would be wrong.
"""
import json
import sys
from collections import Counter
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from database.database import connection

CASE = sys.argv[1] if len(sys.argv) > 1 else "CASE01"

with connection() as c:
    objs = {r[0] for r in c.execute("SELECT name FROM sqlite_master")}
    A = "v_artifacts" if "v_artifacts" in objs else "artifacts"

    total = c.execute(
        f"SELECT COUNT(*) FROM {A} WHERE case_id=? AND artifact_type='event_log'",
        (CASE,)).fetchone()[0]

    # what the sample actually sees
    channels, payload_keys = Counter(), Counter()
    sysmon_in_sample = 0
    for (raw,) in c.execute(
            f"""SELECT raw_data FROM {A} WHERE case_id=?
                AND artifact_type='event_log' LIMIT 400""", (CASE,)):
        try:
            d = json.loads(raw)
        except (json.JSONDecodeError, TypeError):
            continue
        ch = str(d.get("Channel", "?"))
        channels[ch] += 1
        if "sysmon" in ch.lower():
            sysmon_in_sample += 1
        payload = (d.get("_enrich") or {}).get("payload") or {}
        if isinstance(payload, dict):
            payload_keys.update(payload.keys())
    sysmon_total = c.execute(
        f"""SELECT COUNT(*) FROM {A} WHERE case_id=? AND artifact_type='event_log'
            AND json_extract(raw_data,'$.Channel') LIKE '%Sysmon%'""",
        (CASE,)).fetchone()[0]

    print(f"\n{'='*66}\nSAMPLING BIAS CHECK -- {CASE}\n{'='*66}")
    print(f"  event_log rows total          : {total:,}")
    print(f"  Sysmon rows total             : {sysmon_total:,} "
          f"({100*sysmon_total//max(total,1)}%)")
    print(f"  Sysmon rows in the FIRST 400  : {sysmon_in_sample}")

    print(f"\n  channels the sample sees:")
    for ch, n in channels.most_common(8):
        print(f"    {n:>4}  {ch[:56]}")

    print(f"\n  payload fields the sample sees: {len(payload_keys)}")
    for k, n in payload_keys.most_common(10):
        print(f"    {n:>4}  {k}")

    # the fields the LOGSOURCES map depends on, counted properly
    print(f"\n  fields the Sigma map needs, counted across ALL rows "
          f"(not sampled):")
    for field in ("Image", "CommandLine", "ParentImage", "TargetFilename",
                  "TargetObject", "ImageLoaded", "SourceImage", "QueryName",
                  "LogonType", "DestinationIp"):
        n = c.execute(
            f"""SELECT COUNT(*) FROM {A} WHERE case_id=?
                AND json_extract(raw_data,'$._enrich.payload.{field}')
                    IS NOT NULL""", (CASE,)).fetchone()[0]
        seen = "in sample" if field in payload_keys else "NOT IN SAMPLE"
        print(f"    {field:<18} {n:>8,} rows   {seen}")

print(f"\n{'-'*66}")
if sysmon_in_sample == 0:
    print("  VERDICT: the sample contains NO Sysmon rows.")
    print("  Every _enrich.payload.* field looks absent, so verify() rejects")
    print("  13 of 15 LOGSOURCES entries and check_fields() reports rules as")
    print("  dead that are fine. Replace the LIMIT sampling with json_each,")
    print("  which enumerates keys across every row.")
else:
    print(f"  The sample contains {sysmon_in_sample} Sysmon rows, so it happens")
    print("  to work here -- but it is still luck, not correctness. A case")
    print("  ingested in a different order breaks it. Use json_each anyway.")