#!/usr/bin/env python3
"""Why is SIG-33EFC23C duplicated? Three possible causes, different fixes.

    python tests/check_sigma_ids.py

  A. TWO RULES SHARE A UUID upstream. Happens with Sigma rule COLLECTIONS
     (`action: global` plus several rules in one file) and occasionally as an
     upstream data error. Genuine duplication -- skip the second, but say so.

  B. UUID PREFIX COLLISION. The id is sid[:8] -- 32 bits. Across 1,970 rules
     the birthday probability is roughly 0.05%: unlikely, not impossible, and
     it grows with the square of the rule count. Two DIFFERENT rules would
     silently become one.

  C. THE SAME FILE READ TWICE, e.g. a symlink or a nested clone.

Guessing between them and applying the wrong fix means either dropping a real
rule or shipping two rules under one id.
"""
import sys
from collections import Counter, defaultdict
from pathlib import Path

try:
    import yaml
except ImportError:
    sys.exit("pip install pyyaml")

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from config import YARA_RULES_DIR

SRC = Path(YARA_RULES_DIR).parent / "_sources" / "sigmahq" / "rules"
if not SRC.is_dir():
    sys.exit(f"no corpus at {SRC}")

by_uuid = defaultdict(list)
by_prefix = defaultdict(list)
no_uuid = []

for f in sorted(SRC.rglob("*.yml")):
    try:
        docs = [d for d in yaml.safe_load_all(
            f.read_text(encoding="utf-8", errors="replace")) if d]
    except yaml.YAMLError:
        continue
    for doc in docs:
        if not isinstance(doc, dict) or "detection" not in doc:
            continue
        if str(doc.get("status", "")).lower() not in ("stable", "test"):
            continue
        uid = str(doc.get("id", ""))
        title = doc.get("title", "")[:56]
        rel = str(f.relative_to(SRC))
        if not uid:
            no_uuid.append((title, rel))
            continue
        by_uuid[uid].append((title, rel))
        by_prefix[uid.replace("-", "")[:8].upper()].append((uid, title, rel))

print(f"\n{'='*74}\nSIGMA RULE ID ANALYSIS\n{'='*74}")
print(f"  rules considered (stable/test): "
      f"{sum(len(v) for v in by_uuid.values()) + len(no_uuid):,}")
print(f"  distinct UUIDs               : {len(by_uuid):,}")
print(f"  rules with NO UUID           : {len(no_uuid)}")

# --- case A ---------------------------------------------------------------
shared = {u: v for u, v in by_uuid.items() if len(v) > 1}
print(f"\n{'-'*74}\nA. SAME UUID ON MORE THAN ONE RULE: {len(shared)}\n{'-'*74}")
if not shared:
    print("  none -- every UUID is unique upstream")
for uid, entries in list(shared.items())[:8]:
    same_file = len({e[1] for e in entries}) == 1
    print(f"\n  {uid}   ({'same file' if same_file else 'DIFFERENT files'})")
    for title, rel in entries:
        print(f"    {title:<58} {rel}")
    if same_file:
        print("    ^ a Sigma rule COLLECTION: one file, one shared id.")
        print("      Skipping the second is correct.")
    else:
        print("    ^ different files sharing an id -- an upstream data error.")
        print("      Skipping is still correct, but worth reporting upstream.")

# --- case B ---------------------------------------------------------------
collisions = {p: v for p, v in by_prefix.items()
              if len({e[0] for e in v}) > 1}
print(f"\n{'-'*74}\nB. DIFFERENT UUIDs COLLIDING IN THE FIRST 8 HEX: "
      f"{len(collisions)}\n{'-'*74}")
if not collisions:
    print("  none. sid[:8] is unique across this corpus -- but it is 32 bits,")
    print("  so this grows with the square of the rule count. Widening to")
    print("  sid[:12] costs four characters and removes the risk.")
for prefix, entries in list(collisions.items())[:6]:
    print(f"\n  SIG-{prefix}  <-- TWO DIFFERENT RULES WOULD BECOME ONE")
    for uid, title, rel in entries:
        print(f"    {uid}  {title[:44]}")
        print(f"      {rel}")

# --- which one is SIG-33EFC23C? ------------------------------------------
TARGET = "33EFC23C"
print(f"\n{'-'*74}\nTHE ONE THAT CRASHED: SIG-{TARGET}\n{'-'*74}")
hits = by_prefix.get(TARGET, [])
if not hits:
    print(f"  not found in the current corpus")
else:
    uids = {h[0] for h in hits}
    for uid, title, rel in hits:
        print(f"  {uid}")
        print(f"    {title}")
        print(f"    {rel}")
    print(f"\n  distinct UUIDs behind this id: {len(uids)}")
    print(f"  -> CASE {'B (prefix collision)' if len(uids) > 1 else 'A (shared UUID)'}")