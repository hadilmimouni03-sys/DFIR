"""Read-only tools the DFIR assistant may call.

THIS FILE IS THE SECURITY BOUNDARY. The assistant can do exactly what these
four functions allow and nothing else -- no filesystem access, no shell, no
write path to the evidence database. Evidence is the product of an
investigation; an assistant that could silently alter it would be a
chain-of-custody problem, not a feature.

Provider-independent by design: plain functions plus JSON-schema
declarations. Only agent/llm.py knows which model is being used.
"""
import json
import logging
import re
import sqlite3
from pathlib import Path

from config import DATABASE_PATH, DETECTION_RULES_DIR

log = logging.getLogger("agent.tools")

MAX_ROWS = 200            # a wide SELECT will otherwise blow the context window
MAX_CHARS = 20000
QUERY_TIMEOUT_S = 15


def _ro_connection():
    """A connection that CANNOT write, enforced by SQLite itself.

    mode=ro is the real control. The SQL guard below is defence in depth: it
    fails early with a message the model can read and recover from, but the
    database is what refuses the write.
    """
    uri = f"file:{Path(DATABASE_PATH).as_posix()}?mode=ro"
    conn = sqlite3.connect(uri, uri=True, timeout=QUERY_TIMEOUT_S)
    conn.row_factory = sqlite3.Row
    return conn


_FORBIDDEN = re.compile(
    r"\b(INSERT|UPDATE|DELETE|DROP|ALTER|CREATE|REPLACE|ATTACH|DETACH|"
    r"PRAGMA|VACUUM|REINDEX)\b", re.I)


def _check_sql(sql):
    s = (sql or "").strip().rstrip(";").strip()
    if not s:
        raise ValueError("empty query")
    if ";" in s:
        raise ValueError("only ONE statement per call; ';' is not allowed")
    if not re.match(r"^(SELECT|WITH)\b", s, re.I):
        raise ValueError("only SELECT / WITH queries are permitted")
    if _FORBIDDEN.search(s):
        raise ValueError("write and schema statements are not permitted")
    if not re.search(r"\bLIMIT\b", s, re.I):
        s += f" LIMIT {MAX_ROWS}"
    return s


SCHEMA_DOC = """
VIEWS (query these, never the raw tables):

v_artifacts   id, source_id, artifact_type, description, is_noise, raw_data,
              case_id, host, os, source, timestamp_utc, primary_ts_type
              -- one row per artifact. raw_data is a JSON STRING; read inside
              -- it with json_extract(raw_data, '$.FieldName').

v_timeline    ts_utc, ts_type, is_primary, artifact_id, artifact_type,
              description, is_noise, case_id, host, hits, score
              -- ONE ROW PER TIMESTAMP, not per artifact. An artifact with
              -- four MACB timestamps appears four times. hits/score are that
              -- artifact's detection counts.

v_detections  detection_id, artifact_id, engine, rule_id, rule_title,
              severity, score, attack, matched_on, detected_utc,
              artifact_type, description, case_id, host, timestamp_utc
              -- engine: internal | correlation | yara | ioc
              -- attack: JSON array of ATT&CK technique IDs
              -- matched_on: WHICH field and value fired the rule

evidence      source_id, case_id, host, os, tool, tool_version, tool_cmdline,
              source_path, sha256, size_bytes, acquired_utc, status, error
              -- acquisition provenance. status: ok | partial | failed.
              -- A 'failed' or 'partial' row means part of the collection did
              -- not happen, which limits what any answer can claim.

NOTES
  - Timestamps are UTC strings 'YYYY-MM-DDTHH:MM:SS.ffffffZ'; plain string
    comparison works for ranges.
  - is_noise=1 marks known-benign rows.
  - ALWAYS filter by case_id.
"""


# --------------------------------------------------------------------------
# tool implementations
# --------------------------------------------------------------------------
def describe_database():
    with _ro_connection() as conn:
        cases = [dict(r) for r in conn.execute(
            "SELECT case_id, host, COUNT(*) n FROM v_artifacts "
            "GROUP BY 1,2 ORDER BY n DESC")]
        types = [dict(r) for r in conn.execute(
            "SELECT case_id, artifact_type, COUNT(*) n FROM v_artifacts "
            "GROUP BY 1,2 ORDER BY n DESC LIMIT 60")]
        sources = [dict(r) for r in conn.execute(
            "SELECT case_id, tool, status, error FROM evidence "
            "WHERE status != 'ok'")]

    out = (SCHEMA_DOC
           + "\nCASES PRESENT:\n" + json.dumps(cases, indent=1)
           + "\n\nARTIFACT TYPES PRESENT (anything absent was NOT COLLECTED "
             "-- that is a collection gap, not a clean result):\n"
           + json.dumps(types, indent=1))
    if sources:
        out += ("\n\nACQUISITION PROBLEMS -- these limit what can be claimed "
                "about the affected cases:\n" + json.dumps(sources, indent=1))
    return out


def query_evidence(sql):
    try:
        safe = _check_sql(sql)
    except ValueError as e:
        return f"REJECTED: {e}"

    log.info("agent SQL: %s", safe[:400])
    try:
        with _ro_connection() as conn:
            rows = [dict(r) for r in conn.execute(safe)]
    except sqlite3.Error as e:
        return f"SQL ERROR: {e}. Call describe_database() to check the schema."

    if not rows:
        return ("0 rows. This is a RESULT, but confirm the artifact_type you "
                "queried was actually collected -- describe_database() lists "
                "what is present. 'Not collected' is not 'not found'.")
    return f"{len(rows)} row(s):\n{json.dumps(rows, default=str)[:MAX_CHARS]}"


def get_artifact(artifact_id):
    try:
        artifact_id = int(artifact_id)
    except (TypeError, ValueError):
        return "artifact_id must be an integer"

    with _ro_connection() as conn:
        row = conn.execute(
            "SELECT id, case_id, host, artifact_type, description, "
            "timestamp_utc, raw_data FROM v_artifacts WHERE id = ?",
            (artifact_id,)).fetchone()
        if row is None:
            return f"no artifact with id {artifact_id}"
        dets = [dict(r) for r in conn.execute(
            "SELECT rule_id, rule_title, severity, engine, matched_on, attack "
            "FROM v_detections WHERE artifact_id = ?", (artifact_id,))]

    d = dict(row)
    try:
        d["raw_data"] = json.loads(d["raw_data"] or "{}")
    except (json.JSONDecodeError, TypeError):
        pass
    d["detections"] = dets
    return json.dumps(d, indent=1, default=str)[:MAX_CHARS]


def get_rule(rule_id):
    import yaml
    for path in sorted(Path(DETECTION_RULES_DIR).rglob("*.yaml")):
        with open(path, encoding="utf-8") as f:
            for doc in yaml.safe_load_all(f):
                if doc and doc.get("id") == rule_id:
                    return f"# from {path.name}\n" + yaml.safe_dump(
                        doc, sort_keys=False, allow_unicode=True)[:8000]
    return f"no rule with id {rule_id!r}"


# --------------------------------------------------------------------------
# declarations the model sees (OpenAPI-style JSON schema)
# --------------------------------------------------------------------------
TOOL_DECLARATIONS = [
    {
        "type": "function",
        "name": "describe_database",
        "description": (
            "Return the evidence database schema, which artifact types are "
            "present, and any acquisition failures. CALL THIS FIRST, before "
            "any query. Querying a type that was never collected returns zero "
            "rows, which looks identical to a clean host."),
        "parameters": {"type": "object", "properties": {}, "required": []},
    },
    {
        "type": "function",
        "name": "query_evidence",
        "description": (
            "Run one read-only SELECT against the evidence database. A LIMIT "
            "is added automatically if omitted. Prefer the v_* views. Always "
            "filter by case_id."),
        "parameters": {
            "type": "object",
            "properties": {
                "sql": {
                    "type": "string",
                    "description": ("A single SELECT or WITH statement. "
                                    "No semicolons, no writes."),
                },
            },
            "required": ["sql"],
        },
    },
    {
        "type": "function",
        "name": "get_artifact",
        "description": (
            "Return the complete raw_data for one artifact plus every "
            "detection on it. Use after a query narrows things down: raw_data "
            "holds command lines, hashes, registry values and Sysmon payloads "
            "that the one-line description omits."),
        "parameters": {
            "type": "object",
            "properties": {
                "artifact_id": {"type": "integer",
                                "description": "v_artifacts.id"},
            },
            "required": ["artifact_id"],
        },
    },
    {
        "type": "function",
        "name": "get_rule",
        "description": (
            "Return the YAML definition of a detection rule. Use it to explain "
            "why a rule fired, or to judge whether a hit is a false positive "
            "-- the rule's own description, match conditions and exclusions "
            "are the evidence for that judgement."),
        "parameters": {
            "type": "object",
            "properties": {
                "rule_id": {"type": "string",
                            "description": "e.g. MDF-0001, MDM-W005, MDF-C007"},
            },
            "required": ["rule_id"],
        },
    },
]

TOOL_IMPL = {
    "describe_database": describe_database,
    "query_evidence": query_evidence,
    "get_artifact": get_artifact,
    "get_rule": get_rule,
}


def dispatch(name, arguments):
    """Run one tool call.

    Never raises: an error string is a valid result the model can read and
    recover from, whereas an exception ends the investigation mid-question.
    """
    fn = TOOL_IMPL.get(name)
    if fn is None:
        return f"no such tool: {name}"
    try:
        return str(fn(**(arguments or {})))
    except TypeError as e:
        return f"bad arguments for {name}: {e}"
    except Exception as e:                    # noqa: BLE001 - returned to model
        log.warning("tool %s failed: %s", name, e)
        return f"{name} failed: {type(e).__name__}: {e}"
