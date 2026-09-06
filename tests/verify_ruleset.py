#!/usr/bin/env python3
"""Verify what the YARA triage actually did, rather than trusting the counts.

    python tools/verify_ruleset.py

Answers two questions the summary line cannot:

  "Only 11 of 232 rules are memory-safe -- is that right?"
  "0 of 232 carry ATT&CK ids -- surely that's wrong?"

Both are checked against the SOURCE files, not the emitted ones, so a bug in
the emitter cannot hide a bug in the classification.
"""
import re
import sys
from collections import Counter
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from detection.rules_manager import (ATTACK_KEYS, FILE_ONLY, META_RE,
                                     extract_attack, split_rules)
from config import YARA_RULES_DIR

SRC = Path(YARA_RULES_DIR).parent / "_sources" / "dfir_report"
if not SRC.is_dir():
    sys.exit(f"no source at {SRC}. Run: python main.py rules")

rules, meta_keys, why_file = [], Counter(), Counter()
for f in sorted(list(SRC.rglob("*.yar")) + list(SRC.rglob("*.yara"))):
    text = f.read_text(encoding="utf-8", errors="replace")
    for name, body in split_rules(text):
        head = body.split("strings:")[0]
        meta = dict(META_RE.findall(head))
        meta_keys.update(k.lower() for k in meta)
        reasons = [w for pat, w in FILE_ONLY if pat.search(body)]
        why_file.update(reasons)
        rules.append({"name": name, "file": f.name, "meta": meta,
                      "attack": extract_attack(body), "reasons": reasons,
                      "body": body})

print(f"\n{'='*68}\n1. WHY ONLY {len([r for r in rules if not r['reasons']])} "
      f"OF {len(rules)} ARE MEMORY-SAFE\n{'='*68}")
print("  A rule is FILE-ONLY when it uses something that cannot match a\n"
      "  memory region. Counts by reason (a rule can trip several):\n")
for reason, n in why_file.most_common():
    print(f"    {n:>5}  {reason}")
print(f"\n    {len([r for r in rules if not r['reasons']]):>5}  "
      f"memory-safe (no file-only construct)")
print("\n  Spot-check three file-only rules -- confirm the reason is real:\n")
for r in [x for x in rules if x["reasons"]][:3]:
    cond = r["body"].split("condition:")[-1].strip()[:110]
    print(f"    {r['name'][:44]:<46} {r['reasons']}")
    print(f"      condition: {cond}\n")
print("  Spot-check three memory-safe rules:\n")
for r in [x for x in rules if not x["reasons"]][:3]:
    cond = r["body"].split("condition:")[-1].strip()[:110]
    print(f"    {r['name'][:44]:<46}")
    print(f"      condition: {cond}\n")

print(f"{'='*68}\n2. WHY 0 CARRY ATT&CK IDS\n{'='*68}")
print("  Every meta key that appears in the corpus, most common first.\n"
      "  extract_attack() looks only at keys in ATTACK_KEYS or containing\n"
      "  'attack'. If none of these are such a key, the count is CORRECT --\n"
      "  the rules simply do not record techniques.\n")
for key, n in meta_keys.most_common(25):
    mark = "  <-- SEARCHED" if (key in ATTACK_KEYS or "attack" in key) else ""
    print(f"    {n:>5}  {key}{mark}")

with_attack = [r for r in rules if r["attack"]]
print(f"\n  rules with an extracted technique: {len(with_attack)}")

# does a technique id appear ANYWHERE in the meta, under a key we ignore?
TECH = re.compile(r"\bT\d{4}(?:\.\d{3})?\b")
missed = []
for r in rules:
    if r["attack"]:
        continue
    for k, v in r["meta"].items():
        if TECH.search(v):
            missed.append((r["name"], k, v[:60]))
            break
print(f"  rules where a technique id appears under an UNSEARCHED key: "
      f"{len(missed)}")
for name, k, v in missed[:8]:
    print(f"    {name[:36]:<38} {k} = {v}")
if missed:
    print("\n  ^ ADD THOSE KEYS TO ATTACK_KEYS in rules_manager.py.")
else:
    print("\n  None. The rules genuinely do not record ATT&CK techniques --\n"
          "  their meta is description/author/reference/date/hash. The 0 is\n"
          "  accurate, and it is a property of the source, not a parsing bug.")

print(f"\n{'='*68}\n3. WHAT THE EMITTED FILES CONTAIN\n{'='*68}")
for f in sorted(Path(YARA_RULES_DIR).glob("*.yar")):
    text = f.read_text(encoding="utf-8", errors="replace")
    n = len(re.findall(r"^\s*(?:private\s+|global\s+)*rule\s+\w+", text, re.M))
    imports = re.findall(r'^\s*import\s+"(\w+)"', text, re.M)
    used = sorted({m for m in ("pe", "elf", "math", "hash", "macho", "dotnet")
                   if f"{m}." in text})
    missing = [m for m in used if m not in imports]
    print(f"  {f.name:<28} {n:>4} rules  imports={imports or 'none'}")
    if missing:
        print(f"      MISSING IMPORTS: {missing}  -> 'undefined identifier' "
              f"and the whole file fails to compile")