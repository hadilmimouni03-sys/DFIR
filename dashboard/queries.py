"""Every SQL statement the dashboard runs, in one place.

WHY A SEPARATE MODULE
---------------------
Two reasons. First, it can be tested without starting a web server:
`python -m dashboard.queries CASE03` prints what the Overview page will show.
Second, a reviewer can audit exactly what the UI touches in one file, and
confirm the claim made in the header of app.py -- that the dashboard never
writes to the evidence database. Every statement below is a SELECT.

Reuses database.database.connection() rather than opening its own handle, so
the dashboard is bound to the same database the CLI uses. There is no second
source of truth.
"""
import json
from collections import OrderedDict
from pathlib import Path

from database.database import connection

# Order matters: it is the order severities are displayed in, everywhere.
SEVERITIES = ("critical", "high", "medium", "low", "info")

# What raises an alert, as opposed to what merely runs. Medium and low rules
# still execute and still contribute to the triage ranking -- they are context,
# not alerts. Keep BOTH of these in step with report_generator._alerts();
# tests/test_framework.py fails if they drift.
ALERT_SEVERITIES = ("critical", "high")

# Engines whose findings alert regardless of severity. A correlation compares
# fields ACROSS ROWS -- child against parent, psscan against pslist, a download
# against a later execution -- which no single-row rule can express. That makes
# it a structurally different statement, worth surfacing even at medium.
ALERT_ENGINES = ("correlation",)


def _scalar(conn, sql, *params):
    row = conn.execute(sql, params).fetchone()
    return row[0] if row else 0


def cases():
    """Every case in the database, newest import first -- the case selector."""
    with connection() as conn:
        rows = conn.execute("""
            SELECT case_id,
                   COUNT(*)                      AS sources,
                   GROUP_CONCAT(DISTINCT host)   AS hosts,
                   GROUP_CONCAT(DISTINCT os)     AS oses,
                   MAX(imported_utc)             AS last_import
            FROM evidence
            GROUP BY case_id
            ORDER BY MAX(imported_utc) DESC""").fetchall()
    return [{"case_id": r[0], "sources": r[1],
             "hosts": r[2] or "", "os": (r[3] or "").split(",")[0],
             "last_import": r[4] or ""} for r in rows]


# --------------------------------------------------------------------------
# caching
# --------------------------------------------------------------------------
# Some of what the pages show is expensive to compute and does not change
# between clicks: parsing 826 YAML rules takes 5s, and the ATT&CK coverage
# walk takes 13s because it re-derives which artifact types exist. Neither can
# change while the database file is untouched, so the cache key is the
# database's mtime. An ingest or a detect run bumps it and everything
# recomputes on the next page load -- no manual invalidation, and no chance of
# showing a stale number after a run.
_CACHE = {}


def _db_stamp():
    from config import DATABASE_PATH
    try:
        stat = Path(DATABASE_PATH).stat()
        return (stat.st_mtime, stat.st_size)
    except OSError:
        return (0, 0)


def cached(fn):
    def wrapper(*args, **kwargs):
        stamp = _db_stamp()
        key = (fn.__name__, args, tuple(sorted(kwargs.items())))
        hit = _CACHE.get(key)
        if hit is not None and hit[0] == stamp:
            return hit[1]
        # Anything computed against an older database generation is now wrong.
        for stale in [k for k, v in _CACHE.items() if v[0] != stamp]:
            del _CACHE[stale]
        value = fn(*args, **kwargs)
        _CACHE[key] = (stamp, value)
        return value
    wrapper.__name__ = fn.__name__
    wrapper.__doc__ = fn.__doc__
    return wrapper


_RULES = {"mtime": None, "index": {}}


def _rules_index():
    """rule_id -> rule dict, parsed once and cached.

    Parsing 826 rules out of YAML takes seconds, and the sidebar needs the
    rule count on EVERY page -- without this cache each click re-read the
    whole ruleset from disk and the dashboard crawled. Invalidated on the
    newest mtime in the rules directory, so editing a rule and reloading the
    page still shows the new one.
    """
    try:
        from config import DETECTION_RULES_DIR
        from detection.engine import load_rules
        newest = max((p.stat().st_mtime
                      for p in Path(DETECTION_RULES_DIR).glob("*.y*ml")),
                     default=0)
        if _RULES["mtime"] != newest:
            _RULES["index"] = {r["id"]: r for r in load_rules()}
            _RULES["mtime"] = newest
    except Exception:
        pass
    return _RULES["index"]


def _loaded_rule_ids():
    """IDs of every rule currently in the ruleset.

    Needed to say '90 of 826 rules fired' honestly. A rule that fired but is
    NOT in this set (correlation rules, IOC matches, YARA) is counted
    separately -- claiming '90 of 826' when 7 of those 90 are not YAML rules
    would make the arithmetic wrong in a way nobody would notice.
    """
    return set(_rules_index())


@cached
def case_header(case_id):
    """The handful of values the sidebar and top bar need.

    Deliberately NOT overview(): every page renders the shell, and running
    the full Overview aggregation to draw a sidebar meant six extra COUNT(*)
    over half a million rows on every click.
    """
    with connection() as conn:
        rows = conn.execute(
            "SELECT host, os, acquired_utc, status FROM evidence "
            "WHERE case_id=?", (case_id,)).fetchall()
        span = conn.execute(
            "SELECT MIN(ts_utc), MAX(ts_utc) FROM v_timeline WHERE case_id=?",
            (case_id,)).fetchone()
    stamps = [r[2] for r in rows if r[2]]
    return {
        "hosts": sorted({r[0] for r in rows}),
        "os": next((r[1] for r in rows if r[1]), "unknown"),
        "sources_total": len(rows),
        "last_import": max(stamps) if stamps else "",
        "span_start": (span[0] or "") if span else "",
        "span_end": (span[1] or "") if span else "",
    }


@cached
def overview(case_id):
    """Everything the Overview page needs, in one round trip per question."""
    with connection() as conn:
        artifacts = _scalar(
            conn, "SELECT COUNT(*) FROM v_artifacts WHERE case_id=?", case_id)
        noise = _scalar(
            conn, "SELECT COUNT(*) FROM v_artifacts WHERE case_id=? "
                  "AND is_noise=1", case_id)
        events = _scalar(
            conn, "SELECT COUNT(*) FROM v_timeline WHERE case_id=?", case_id)
        detections = _scalar(
            conn, "SELECT COUNT(*) FROM v_detections WHERE case_id=?", case_id)

        fired = {r[0] for r in conn.execute(
            "SELECT DISTINCT rule_id FROM v_detections WHERE case_id=?",
            (case_id,))}

        sources = conn.execute("""
            SELECT host, tool, tool_version, source_path, sha256, size_bytes,
                   acquired_utc, status, error, os
            FROM evidence WHERE case_id=? ORDER BY acquired_utc""",
            (case_id,)).fetchall()

        sev_rows = conn.execute("""
            SELECT severity, COUNT(*) FROM v_detections
            WHERE case_id=? GROUP BY severity""", (case_id,)).fetchall()

        type_rows = conn.execute("""
            SELECT artifact_type, COUNT(*) FROM v_artifacts
            WHERE case_id=? GROUP BY artifact_type
            ORDER BY 2 DESC""", (case_id,)).fetchall()

        # Alerts: critical + high, grouped by RULE. A rule firing 47 times is
        # one observation repeated, not 47 findings -- grouping is the whole
        # point of this table.
        alert_rows = conn.execute(f"""
            SELECT d.rule_id, d.rule_title, d.severity, COUNT(*),
                   MIN(a.timestamp_utc), MAX(a.timestamp_utc), d.attack,
                   d.engine
            FROM detections d JOIN v_artifacts a ON a.id = d.artifact_id
            WHERE a.case_id = ?
              AND (d.severity IN ({','.join('?' * len(ALERT_SEVERITIES))})
                   OR d.engine IN ({','.join('?' * len(ALERT_ENGINES))}))
            GROUP BY d.rule_id, d.rule_title, d.severity, d.engine
            ORDER BY CASE d.severity WHEN 'critical' THEN 0 ELSE 1 END,
                     COUNT(*) DESC""",
            (case_id, *ALERT_SEVERITIES, *ALERT_ENGINES)).fetchall()

        span = conn.execute(
            "SELECT MIN(ts_utc), MAX(ts_utc) FROM v_timeline WHERE case_id=?",
            (case_id,)).fetchone()

    loaded = _loaded_rule_ids()
    fired_from_ruleset = fired & loaded if loaded else set()
    other_engines = sorted(fired - loaded)

    severity = OrderedDict(
        (s, 0) for s in SEVERITIES)
    for sev, n in sev_rows:
        severity[sev or "info"] = severity.get(sev or "info", 0) + n

    failures = [{"host": r[0], "tool": r[1], "status": r[7],
                 "error": r[8] or "no reason recorded"}
                for r in sources if (r[7] or "ok") != "ok"]

    return {
        "case_id": case_id,
        "hosts": sorted({r[0] for r in sources}),
        "os": next((r[9] for r in sources if r[9]), "unknown"),
        "artifacts": artifacts,
        "noise": noise,
        "events": events,
        "detections": detections,
        "rules_loaded": len(loaded),
        "rules_fired": len(fired_from_ruleset),
        "rules_silent": max(len(loaded) - len(fired_from_ruleset), 0),
        "other_engine_rules": other_engines,
        "sources_total": len(sources),
        "sources_failed": len(failures),
        "failures": failures,
        "severity": severity,
        "artifact_types": [{"type": t, "count": n} for t, n in type_rows],
        "alerts": [{"rule_id": r[0], "title": r[1] or "", "severity": r[2],
                    "hits": r[3], "first": r[4] or "", "last": r[5] or "",
                    "attack": _attack(r[6]), "engine": r[7]}
                   for r in alert_rows],
        "span_start": (span[0] or "") if span else "",
        "span_end": (span[1] or "") if span else "",
        "last_import": _last_import(sources),
    }


def _attack(blob):
    if not blob:
        return []
    try:
        value = json.loads(blob)
        return value if isinstance(value, list) else [value]
    except (ValueError, TypeError):
        return []


def _last_import(sources):
    stamps = [r[6] for r in sources if r[6]]
    return max(stamps) if stamps else ""


def donut(items, limit=6):
    """Arc geometry for the artifact-type donut, computed server side.

    Drawn as an inline SVG rather than a charting library: the Overview page
    then needs no JavaScript and no CDN, which matters because this tool may
    well run on an isolated analysis VM with no internet access.
    """
    top = items[:limit]
    rest = sum(i["count"] for i in items[limit:])
    if rest:
        top = top + [{"type": f"{len(items) - limit} other types",
                      "count": rest}]

    total = sum(i["count"] for i in top) or 1
    circumference = 2 * 3.14159265 * 54
    palette = ["#3B9EFF", "#A371F7", "#3FB950", "#DB61A2",
               "#FF8A50", "#E3B341", "#8B949E"]

    out, offset = [], 0.0
    for i, item in enumerate(top):
        length = circumference * item["count"] / total
        out.append({**item,
                    "colour": palette[i % len(palette)],
                    "dash": f"{length:.2f} {circumference - length:.2f}",
                    "offset": f"{-offset:.2f}",
                    "pct": 100.0 * item["count"] / total})
        offset += length
    return out


@cached
def detections(case_id, severities=(), artifact_type="", search="", limit=300):
    """Detections grouped BY RULE, not one row per hit.

    A rule firing 4,377 times is one observation repeated. Listing every hit
    would bury the twelve rules that matter under a rule that matched a
    substring, which is exactly the failure this project already hit once.
    """
    where = ["a.case_id = ?"]
    params = [case_id]

    if severities:
        where.append(f"d.severity IN ({','.join('?' * len(severities))})")
        params.extend(severities)
    if artifact_type:
        where.append("a.artifact_type = ?")
        params.append(artifact_type)
    if search:
        where.append("(d.rule_id LIKE ? OR d.rule_title LIKE ?)")
        params.extend([f"%{search}%", f"%{search}%"])

    # artifacts+evidence rather than v_artifacts, and no MIN/MAX on the
    # timestamp: the view LEFT JOINs 573k events, and pulling a first/last
    # seen the table does not even display cost 15 seconds a page.
    where = [w.replace("a.case_id", "v.case_id") for w in where]
    sql = f"""
        SELECT d.rule_id, d.rule_title, d.severity, COUNT(*),
               d.attack, d.engine,
               GROUP_CONCAT(DISTINCT a.artifact_type)
        FROM detections d
        JOIN artifacts a ON a.id = d.artifact_id
        JOIN evidence  v ON v.source_id = a.source_id
        WHERE {' AND '.join(where)}
        GROUP BY d.rule_id, d.rule_title, d.severity, d.engine
        ORDER BY CASE d.severity
                   WHEN 'critical' THEN 0 WHEN 'high' THEN 1
                   WHEN 'medium' THEN 2 WHEN 'low' THEN 3 ELSE 4 END,
                 COUNT(*) DESC
        LIMIT ?"""
    params.append(limit)

    with connection() as conn:
        rows = conn.execute(sql, params).fetchall()
        total = _scalar(
            conn, "SELECT COUNT(*) FROM v_detections WHERE case_id=?", case_id)

    # The artifact-type filter list comes from the cached Overview rather than
    # its own SELECT DISTINCT: distinct types over half a million artifact
    # rows is a 12-second table scan, and Overview has already paid for it.
    types = sorted(t["type"] for t in overview(case_id)["artifact_types"])

    return {
        "rows": [{"rule_id": r[0], "title": r[1] or "", "severity": r[2],
                  "hits": r[3], "attack": _attack(r[4]), "engine": r[5],
                  "artifact_types": (r[6] or "").split(",")[:2]}
                 for r in rows],
        "artifact_types": types,
        "total_detections": total,
    }


@cached
def rule_detail(case_id, rule_id):
    """Everything known about one rule, plus a few real hits of it.

    The provenance fields -- Sigma source path and licence -- are the point.
    A reader should be able to see that a finding came from a rule somebody
    else argued over, and go read it.
    """
    rule = _rules_index().get(rule_id, {})
    # Joins artifacts+evidence directly rather than through v_artifacts, and
    # orders by detection_id instead of the view's joined timestamp: ordering
    # on timestamp_utc forces the whole 573k-row events LEFT JOIN to be
    # materialised for what is ultimately eight rows.
    with connection() as conn:
        hits = conn.execute("""
            SELECT (SELECT ts_utc FROM events
                     WHERE artifact_id = a.id AND is_primary = 1),
                   a.artifact_type, d.matched_on, a.description, d.severity
            FROM detections d
            JOIN artifacts a ON a.id = d.artifact_id
            JOIN evidence  v ON v.source_id = a.source_id
            WHERE v.case_id = ? AND d.rule_id = ?
            ORDER BY d.detection_id DESC LIMIT 8""",
            (case_id, rule_id)).fetchall()
        meta = conn.execute("""
            SELECT d.rule_title, d.severity, d.engine, d.attack, COUNT(*)
            FROM detections d
            JOIN artifacts a ON a.id = d.artifact_id
            JOIN evidence  v ON v.source_id = a.source_id
            WHERE v.case_id = ? AND d.rule_id = ?
            GROUP BY d.rule_title, d.severity, d.engine, d.attack""",
            (case_id, rule_id)).fetchone()

    return {
        "rule_id": rule_id,
        "title": (meta[0] if meta else None) or rule.get("title", ""),
        "severity": (meta[1] if meta else None) or rule.get("severity", ""),
        "engine": meta[2] if meta else "",
        "hits": meta[4] if meta else 0,
        "attack": _attack(meta[3]) if meta else (rule.get("attack") or []),
        "description": rule.get("description", ""),
        "scope": (rule.get("scope") or {}).get("artifact_type", []),
        "sigma_source": rule.get("sigma_source", ""),
        "sigma_licence": rule.get("sigma_licence", ""),
        "sigma_level": rule.get("sigma_level", ""),
        "verification": rule.get("verification", ""),
        "samples": [{"ts": h[0] or "", "type": h[1], "matched_on": h[2] or "",
                     "description": (h[3] or "")[:200], "severity": h[4]}
                    for h in hits],
    }


@cached
def triage(case_id, top=15, min_rules=2):
    """Highest-scoring processes. A RANKING, never a verdict.

    Score is the sum of each distinct rule's own score (critical 85, high 65,
    medium 40, low 20), so it is shown RAW rather than normalised to 0-100:
    a score of 420 means 'eight independent rules', and rescaling would throw
    away the only thing the number actually tells you.
    """
    try:
        from detection.cluster import clusters
        data = clusters(case_id, min_rules=min_rules)
    except Exception:
        return {"clusters": [], "total": 0, "shown": 0}

    picked = data["clusters"][:top]
    return {
        "clusters": [{
            "rank": i + 1,
            "pid": c.get("pid") or "-",
            "name": (c.get("names") or ["unknown"])[0],
            "names": c.get("names") or [],
            "score": c.get("score", 0),
            "severity": c.get("severity", "info"),
            "rule_count": c.get("rule_count", 0),
            "hit_count": c.get("hit_count", 0),
            "attack": c.get("attack") or [],
            "first": c.get("first_seen") or "",
            "last": c.get("last_seen") or "",
            "hits": c.get("hits") or [],
        } for i, c in enumerate(picked)],
        "total": len(data["clusters"]),
        "shown": len(picked),
        "total_detections": data.get("total_detections", 0),
    }


# Column order of the matrix. Ordered as the ATT&CK Enterprise matrix is, so a
# reader who knows ATT&CK can find a tactic where they expect it.
TACTIC_ORDER = [
    ("initial-access", "Initial Access"),
    ("execution", "Execution"),
    ("persistence", "Persistence"),
    ("privilege-escalation", "Privilege Escalation"),
    ("defense-evasion", "Defense Evasion"),
    ("credential-access", "Credential Access"),
    ("discovery", "Discovery"),
    ("lateral-movement", "Lateral Movement"),
    ("collection", "Collection"),
    ("command-and-control", "Command and Control"),
    ("exfiltration", "Exfiltration"),
    ("impact", "Impact"),
]


@cached
def attack_matrix(case_id):
    """The ATT&CK grid, with FOUR states rather than the usual two.

    not-covered  the framework has no rule for it -- an honest blank
    clean        rules exist and ran, and found nothing: a RESULT
    1-2 / 3-9 / 10-29 / 30+   how much fired

    Collapsing 'we never looked' and 'we looked and it was clean' into one
    grey cell is the single most misleading thing an ATT&CK heatmap can do.
    """
    from mitre.attack_mapper import TACTICS, TECHNIQUES, covered, detected

    hits = detected(case_id)
    clean = set(covered(case_id)) - set(hits)

    columns = []
    for key, label in TACTIC_ORDER:
        cells = []
        for tid, tactics in TACTICS.items():
            if key not in tactics:
                continue
            count = hits.get(tid, {}).get("hits", 0) if tid in hits else 0
            if tid in hits:
                state = ("h30" if count >= 30 else "h10" if count >= 10
                         else "h3" if count >= 3 else "h1")
            elif tid in clean:
                state = "clean"
            else:
                state = "none"
            cells.append({
                "id": tid,
                "name": TECHNIQUES.get(tid, tid),
                "count": count,
                "state": state,
                "severity": hits.get(tid, {}).get("severity", "")
                            if tid in hits else "",
            })
        # Fired first, then examined-clean, then never-covered: the reader's
        # eye should land on what happened, not on the alphabet.
        cells.sort(key=lambda c: (c["state"] == "none", c["state"] == "clean",
                                  -c["count"], c["id"]))
        columns.append({"key": key, "label": label, "cells": cells,
                        "fired": sum(1 for c in cells
                                     if c["state"].startswith("h"))})

    return {
        "columns": columns,
        "detected": len(hits),
        "clean": len(clean),
        "total_techniques": len(TACTICS),
    }


@cached
def rulesets():
    """Provenance: which rulesets, which version, under which licence."""
    try:
        from detection.rules_manager import read_manifest
        data = read_manifest() or {}
    except Exception:
        return []
    out = []
    for name, info in sorted(data.items()):
        # `_validation` holds YARA compile results, not a ruleset. Anything
        # underscore-prefixed is bookkeeping, not provenance.
        if name.startswith("_") or not isinstance(info, dict):
            continue
        out.append({
            "name": name,
            "version": info.get("version") or "not recorded",
            "total": info.get("rules_total", ""),
            "file_rules": info.get("file_rules", ""),
            "memory_rules": info.get("memory_rules", ""),
            "fetched": (info.get("updated_utc") or "")[:19],
            "translated": info.get("sigma_translated", ""),
            "refused": info.get("sigma_refused", ""),
            "licence": (info.get("licence") or "")[:64],
            "url": info.get("source_url", ""),
        })
    return out


@cached
def collection_gaps(case_id):
    """Rules that could not fire because their artifact type is absent.

    Kept apart from wrong-OS rules: a Linux rule on a Windows host is not a
    gap, it is not applicable, and listing it as a gap would imply a
    collection failure that never happened.
    """
    try:
        from detection.engine import coverage
        # Hand it the cached ruleset: coverage() calls load_rules()
        # itself otherwise, and that is 5 seconds of YAML per page load.
        cov = coverage(case_id, rules=list(_rules_index().values()))
    except Exception:
        return {"blocked": [], "runnable": 0, "not_applicable": 0}

    grouped = {}
    for rid, _title, types in cov["blocked"]:
        grouped.setdefault(", ".join(types), []).append(rid)

    return {
        "blocked": [{"types": t, "count": len(ids), "ids": ids}
                    for t, ids in sorted(grouped.items(),
                                         key=lambda kv: -len(kv[1]))],
        "runnable": len(cov["runnable"]),
        "not_applicable": len(cov.get("not_applicable", [])),
    }


if __name__ == "__main__":                      # quick check without a server
    import sys
    target = sys.argv[1] if len(sys.argv) > 1 else cases()[0]["case_id"]
    data = overview(target)
    for key, value in data.items():
        if isinstance(value, list) and len(value) > 4:
            print(f"{key:20} [{len(value)} items] {value[:2]} ...")
        else:
            print(f"{key:20} {value}")
