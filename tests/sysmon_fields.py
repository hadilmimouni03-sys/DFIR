# tests/check_sysmon_fields.py
import json, sys
from collections import Counter
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from database.database import connection

with connection() as c:
    print("=== Sysmon events by ID ===")
    for eid, n in c.execute("""
            SELECT json_extract(raw_data,'$.EventId'), COUNT(*)
            FROM v_artifacts
            WHERE case_id='CASE01' AND artifact_type='event_log'
              AND json_extract(raw_data,'$.Channel') LIKE '%Sysmon%'
            GROUP BY 1 ORDER BY 2 DESC LIMIT 15"""):
        meaning = {"1":"Process Create","3":"Network Connect","5":"Process Terminate",
                   "7":"Image Load","8":"CreateRemoteThread","10":"ProcessAccess",
                   "11":"File Create","12":"Registry Create/Delete",
                   "13":"Registry Set Value","22":"DNS Query",
                   "23":"File Delete","25":"Process Tampering"}.get(str(eid),"")
        print(f"  {n:>8,}  EventID {eid:<4} {meaning}")

    print("\n=== fields extracted from Sysmon EventData ===")
    names = Counter()
    for (p,) in c.execute("""
            SELECT json_extract(raw_data,'$._enrich.payload') FROM v_artifacts
            WHERE case_id='CASE01' AND artifact_type='event_log'
              AND json_extract(raw_data,'$.Channel') LIKE '%Sysmon%'
              AND json_extract(raw_data,'$._enrich.payload') != '{}'
            LIMIT 3000"""):
        try:
            for k in json.loads(p or "{}"):
                names[k] += 1
        except json.JSONDecodeError:
            pass
    if not names:
        print("  NOTHING EXTRACTED -- the flattener is not reaching Sysmon payloads")
    for k, n in names.most_common(30):
        print(f"  {k:<28} {n:>6}")

    print("\n=== a real Event 1 (Process Create) ===")
    row = c.execute("""
            SELECT json_extract(raw_data,'$._enrich.payload') FROM v_artifacts
            WHERE case_id='CASE01' AND artifact_type='event_log'
              AND json_extract(raw_data,'$.Channel') LIKE '%Sysmon%'
              AND json_extract(raw_data,'$.EventId') = '1' LIMIT 1""").fetchone()
    if row and row[0]:
        for k, v in json.loads(row[0]).items():
            print(f"  {k:<24} {str(v)[:70]}")
    else:
        print("  no Event 1 found, or its payload is empty")