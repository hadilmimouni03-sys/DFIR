"""Differential test: does the TRANSLATED rule mean what the SIGMA rule meant?

    python tests/diff_test_sigma.py                 # every translated rule
    python tests/diff_test_sigma.py --id SIG-WINREG-3F7030CD
    python tests/diff_test_sigma.py --show-passing

THE GAP THIS FILLS
-------------------
`verify()` answers "can this rule interact with my evidence?" -- do the fields
it references exist on artifacts of the scoped type. That is a real check and
it caught real problems.

It has never answered the more important question: "does this rule MEAN what
the Sigma rule meant?" A translation can reference every correct field, pass
verification, scan cleanly, and still invert an OR into an AND, drop a filter,
or lose a wildcard. It would run, report plausible numbers, and be wrong --
which is worse than crashing, because nothing signals it.

HOW IT WORKS
-------------
For each translated rule:

  1. Read the ORIGINAL Sigma detection block.
  2. Generate synthetic events from it:
       - one satisfying each selection      -> SHOULD match
       - one satisfying a filter            -> SHOULD NOT match
       - one satisfying nothing             -> SHOULD NOT match
       - one satisfying only part of an AND -> SHOULD NOT match
  3. Evaluate each event TWICE:
       a) against Sigma's semantics, implemented here INDEPENDENTLY
       b) against the translated rule, through engine.eval_block
  4. Any disagreement is a translation bug, and the event that exposed it is
     printed so it can be reproduced.

WHY THE REFERENCE IMPLEMENTATION IS SEPARATE
----------------------------------------------
The evaluator below deliberately does NOT import from sigma_translator. If it
reused the translator's own condition parsing, the test would compare the
translator against itself and pass no matter what it did. It reads the raw
Sigma detection block and applies Sigma's documented semantics directly.

That means the two implementations can disagree for two reasons: the
translator is wrong, or this reference is wrong. Both are worth knowing, and
a disagreement always deserves reading before it is dismissed.

WHAT THIS DOES NOT DO
-----------------------
It does not measure false positives. That needs real evidence and human
judgement about whether a hit is plausible -- see `--rates`, which flags rules
whose hit RATE is high enough that they are almost certainly matching
something structural rather than detecting anything.
"""
import argparse
import fnmatch
import json
import logging
import sys
from collections import Counter
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

try:
    import yaml
except ImportError:
    sys.exit("pip install pyyaml")

from config import DETECTION_RULES_DIR, YARA_RULES_DIR
from detection.engine import eval_block, eval_exclude, load_rules

log = logging.getLogger(__name__)


# ==========================================================================
# REFERENCE IMPLEMENTATION OF SIGMA SEMANTICS
#
# Independent of the translator on purpose. Implements the documented rules:
#   - a selection is a map: all keys must match (AND)
#   - a list value on a key: any element matches (OR)
#   - a list of maps: any map matches (OR)
#   - `|contains`, `|startswith`, `|endswith`, `|re`, `|all`
#   - `*` wildcards in plain values
#   - `null` matches an absent field
# ==========================================================================
def _match_value(actual, expected, modifier=""):
    """One field against one expected value, per Sigma's modifiers."""
    if expected is None:
        return actual is None or actual == ""
    if actual is None:
        return False
    a, e = str(actual), str(expected)
    al, el = a.lower(), e.lower()          # Sigma is case-insensitive

    if modifier == "contains":
        return el in al
    if modifier == "startswith":
        return al.startswith(el)
    if modifier == "endswith":
        return al.endswith(el)
    if modifier == "re":
        import re as _re
        try:
            return bool(_re.search(e, a, _re.I))
        except _re.error:
            return False
    if "*" in e or "?" in e:
        return fnmatch.fnmatch(al, el)
    return al == el


def _match_field(event, key, expected):
    """One `field|modifier: value` entry. A list value is an OR."""
    parts = key.split("|")
    field, mods = parts[0], [m.lower() for m in parts[1:]]

    # modifiers this reference does not model -- the translator should have
    # REFUSED these, so reaching one means the refusal list has a hole
    for m in mods:
        if m in ("base64", "base64offset", "utf16", "utf16le", "utf16be",
                 "wide", "cidr", "fieldref", "expand"):
            raise NotImplementedError(f"modifier |{m} should have been refused")

    mod = next((m for m in mods
                if m in ("contains", "startswith", "endswith", "re")), "")
    require_all = "all" in mods
    actual = event.get(field)

    if isinstance(expected, list):
        results = [_match_value(actual, v, mod) for v in expected]
        return all(results) if require_all else any(results)
    return _match_value(actual, expected, mod)


def _match_selection(event, sel):
    """A selection: a map (all keys AND) or a list of maps (any map OR)."""
    if isinstance(sel, list):
        return any(_match_selection(event, s) for s in sel)
    if not isinstance(sel, dict):
        return False
    return all(_match_field(event, k, v) for k, v in sel.items())


def sigma_verdict(detection, event):
    """Evaluate a Sigma detection block against one event.

    Supports the condition shapes the translator claims to accept. Anything
    else raises, which is itself informative: the translator accepted a shape
    this reference cannot model, so one of the two is wrong about what is
    supported.
    """
    cond = str(detection.get("condition", "")).strip().lower()
    names = [k for k in detection if k != "condition"]

    def sel(name):
        return _match_selection(event, detection.get(name, {}))

    # `X and not Y`, `X and not 1 of filter_*`, etc.
    if " and not " in cond:
        left, right = cond.split(" and not ", 1)
        return _cond_part(left, detection, event, names) and \
            not _cond_part(right, detection, event, names)
    if " and " in cond and " or " not in cond:
        return all(_cond_part(p, detection, event, names)
                   for p in cond.split(" and "))
    if " or " in cond and " and " not in cond:
        return any(_cond_part(p, detection, event, names)
                   for p in cond.split(" or "))
    return _cond_part(cond, detection, event, names)


def _cond_part(part, detection, event, names):
    part = part.strip().strip("()").strip()

    if part.startswith("all of "):
        pat = part[7:].strip()
        matched = [n for n in names if fnmatch.fnmatch(n, pat.replace("them", "*"))]
        return all(_match_selection(event, detection[n]) for n in matched)

    if part.startswith("1 of ") or part.startswith("any of "):
        pat = part.split(" of ", 1)[1].strip()
        matched = [n for n in names if fnmatch.fnmatch(n, pat.replace("them", "*"))]
        return any(_match_selection(event, detection[n]) for n in matched)

    if part.startswith("not "):
        return not _cond_part(part[4:], detection, event, names)

    if part in detection:
        return _match_selection(event, detection[part])

    raise NotImplementedError(f"condition shape not modelled: {part!r}")


# ==========================================================================
# SYNTHETIC EVENT GENERATION
# ==========================================================================
def _concrete(expected, mod=""):
    """A value that SATISFIES this expectation."""
    if expected is None:
        return None
    if isinstance(expected, list):
        expected = expected[0]
    v = str(expected)
    if mod == "contains":
        return f"prefix-{v}-suffix"
    if mod == "startswith":
        return f"{v}-tail"
    if mod == "endswith":
        return f"head-{v}"
    if mod == "re":
        return v.replace("\\\\", "\\").replace(".*", "X").replace("\\", "")
    return v.replace("*", "X").replace("?", "Y")


def _violating(expected, mod=""):
    """A value that does NOT satisfy this expectation."""
    return "zzz-no-match-zzz"


def _events_from(detection):
    """Synthetic events with their EXPECTED verdicts under Sigma semantics.

    Returns [(label, event)]. The verdict is not asserted here -- both
    implementations are asked, and the test is that they AGREE.
    """
    out = []
    names = [k for k in detection if k != "condition"]

    def build(sel, satisfy=True):
        ev = {}
        sels = sel if isinstance(sel, list) else [sel]
        for s in sels[:1]:
            if not isinstance(s, dict):
                continue
            for k, v in s.items():
                parts = k.split("|")
                field = parts[0]
                mod = next((m for m in parts[1:]
                            if m in ("contains", "startswith", "endswith",
                                     "re")), "")
                ev[field] = (_concrete(v, mod) if satisfy
                             else _violating(v, mod))
        return ev

    # one event satisfying each named selection
    for n in names:
        try:
            ev = build(detection[n], satisfy=True)
            if ev:
                out.append((f"satisfies {n}", ev))
        except Exception:
            continue

    # one satisfying a selection but ALSO a filter -- exercises exclusions,
    # which are the single most commonly dropped part of a translation
    sels = [n for n in names if not n.startswith("filter")]
    filts = [n for n in names if n.startswith("filter")]
    if sels and filts:
        ev = build(detection[sels[0]], satisfy=True)
        ev.update(build(detection[filts[0]], satisfy=True))
        out.append((f"satisfies {sels[0]} AND {filts[0]}", ev))

    # one satisfying nothing
    if names:
        out.append(("satisfies nothing", build(detection[names[0]],
                                               satisfy=False)))

    # one satisfying only PART of a multi-key selection -- exercises AND
    for n in names:
        s = detection[n]
        if isinstance(s, dict) and len(s) > 1:
            ev = build(s, satisfy=True)
            k = list(ev)[-1]
            ev[k] = "zzz-partial-zzz"
            out.append((f"satisfies {n} except {k}", ev))
            break

    return out


def _as_artifact(event, spec):
    """Wrap a synthetic event the way the ingestor would, so the translated
    rule's field paths (raw_data._enrich.payload.X) resolve."""
    prefix = spec.get("prefix", "raw_data.")
    raw = {}
    if prefix.startswith("raw_data._enrich.payload."):
        raw = {"_enrich": {"payload": dict(event)}}
        # guards reference raw_data.EventId / raw_data.Channel at TOP level
        for g in spec.get("guard", []):
            f = g["field"].rsplit(".", 1)[-1]
            raw[f] = g.get("equals") or (g.get("equals_any") or [""])[0]
    else:
        raw = dict(event)
        for g in spec.get("guard", []):
            raw[g["field"].rsplit(".", 1)[-1]] = (
                g.get("equals") or (g.get("equals_any") or [""])[0])
    return {"id": 0, "artifact_type": "event_log", "host": "T", "source": "T",
            "description": "", "timestamp_utc": "", "raw_data": json.dumps(raw)}, raw


# ==========================================================================
def main():
    ap = argparse.ArgumentParser(description=__doc__,
                                 formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--id", help="test one rule id")
    ap.add_argument("--show-passing", action="store_true")
    ap.add_argument("--limit", type=int, default=0)
    args = ap.parse_args()

    logging.basicConfig(level=logging.WARNING, format="%(message)s")

    derived = Path(DETECTION_RULES_DIR) / "sigma_derived.yaml"
    if not derived.exists():
        derived = Path(DETECTION_RULES_DIR).parent / "yaml_sigma" / "sigma_derived.yaml"
    if not derived.exists():
        sys.exit(f"no sigma_derived.yaml -- run:\n"
                 f"  python main.py rules --no-fetch --translate --verify CASE01")

    corpus = Path(YARA_RULES_DIR).parent / "_sources" / "sigmahq"
    if not corpus.is_dir():
        sys.exit(f"no Sigma corpus at {corpus}")

    from detection.sigma_translator import LOGSOURCES

    translated = [d for d in yaml.safe_load_all(
        derived.read_text(encoding="utf-8")) if d]
    if args.id:
        translated = [d for d in translated if d["id"] == args.id]
        if not translated:
            sys.exit(f"no rule {args.id}")

    print(f"\n{'='*76}\nDIFFERENTIAL TEST -- {len(translated)} translated rule(s)"
          f"\n{'='*76}")
    print("  Each rule is evaluated by TWO independent implementations:")
    print("    (a) Sigma's semantics, implemented in this file")
    print("    (b) the translated rule, through engine.eval_block")
    print("  A disagreement is a translation bug.\n")

    agree = disagree = skipped = 0
    problems, skip_reasons = [], Counter()

    for rule in translated[:args.limit or None]:
        src = rule.get("sigma_source")
        if not src:
            skip_reasons["no sigma_source field (apply Edit A)"] += 1
            skipped += 1
            continue
        path = corpus / src
        if not path.exists():
            skip_reasons["source file not found"] += 1
            skipped += 1
            continue
        try:
            doc = next(d for d in yaml.safe_load_all(
                path.read_text(encoding="utf-8"))
                if isinstance(d, dict) and "detection" in d)
        except (StopIteration, yaml.YAMLError):
            skip_reasons["source unparseable"] += 1
            skipped += 1
            continue

        detection = doc["detection"]
        ls = doc.get("logsource") or {}
        spec = LOGSOURCES.get((str(ls.get("product", "")).lower(),
                               str(ls.get("category") or ls.get("service")
                                   or "").lower())) or {}

        for label, event in _events_from(detection):
            try:
                want = sigma_verdict(detection, event)
            except NotImplementedError as e:
                skip_reasons[str(e)[:52]] += 1
                skipped += 1
                break

            row, raw = _as_artifact(event, spec)
            try:
                if eval_exclude(row, raw, rule.get("exclude")):
                    got = False
                else:
                    got, _why = eval_block(row, raw, rule["match"])
            except Exception as e:
                problems.append((rule["id"], label, "RAISED", str(e)[:60],
                                 event, src))
                disagree += 1
                continue

            if want == got:
                agree += 1
                if args.show_passing:
                    print(f"  [ok] {rule['id']:<24} {label:<38} both "
                          f"{'MATCH' if want else 'no match'}")
            else:
                disagree += 1
                problems.append((rule["id"], label,
                                 "sigma=MATCH ours=no" if want else
                                 "sigma=no ours=MATCH", "", event, src))

    print(f"{'-'*76}")
    print(f"  agreed    : {agree:,}")
    print(f"  DISAGREED : {disagree:,}")
    print(f"  skipped   : {skipped:,}")

    if skip_reasons:
        print(f"\n  why rules were skipped:")
        for why, n in skip_reasons.most_common(8):
            print(f"    {n:>5}  {why}")

    if problems:
        print(f"\n{'='*76}\nDISAGREEMENTS -- each is a translation bug OR a "
              f"bug in this reference\n{'='*76}")
        for rid, label, verdict, err, event, src in problems[:25]:
            print(f"\n  {rid}   {verdict}")
            print(f"    case  : {label}")
            print(f"    source: {src}")
            if err:
                print(f"    error : {err}")
            print(f"    event : {json.dumps(event)[:150]}")
        if len(problems) > 25:
            print(f"\n  ... and {len(problems)-25} more")
        print(f"\n  Reproduce one:")
        print(f"    python tests/diff_test_sigma.py --id {problems[0][0]}")
    else:
        print(f"\n  No disagreements. That does NOT mean the ruleset is "
              f"correct --\n  only that the translated logic matches Sigma's "
              f"on the cases tested.\n  It says nothing about false positives; "
              f"see --rates for that.")

    return 1 if disagree else 0


if __name__ == "__main__":
    sys.exit(main())