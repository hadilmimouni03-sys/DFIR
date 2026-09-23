"""Runs the acquisition pipeline as a background job, for the Run screen.

WHY THE FOUR STAGES ARE DRIVEN FROM HERE, NOT BY `main.py pipeline`
-------------------------------------------------------------------
Two reasons, and both are about the UI rather than taste.

`cmd_pipeline` hardcodes the Windows `cmd_acquire`, so it cannot run on a
Linux host at all. Driving the subcommands from here gives a working Linux
path today without touching the CLI.

More importantly, `pipeline` reports a single exit code for the whole chain,
while the screen has to say WHICH stage is running and WHICH one failed. That
needs per-stage boundaries, which only exist if something walks the stages.

WHY A THREAD AND A LOG FILE, NOT CELERY OR WEBSOCKETS
------------------------------------------------------
An acquisition takes 20-60 minutes, so it cannot be a request. But it is also
ONE job on ONE machine for ONE analyst -- a task queue with a broker would be
more moving parts than the thing it runs. A thread writes the combined output
to a file; the browser asks for the bytes after the offset it already has.
Polling a growing file is unglamorous and exactly sufficient.

Runs live in memory and are lost if the server restarts; the log file and the
evidence survive, which is what actually matters.
"""
import logging
import os
import subprocess
import sys
import threading
import time
import uuid
from datetime import datetime, timezone
from pathlib import Path

from config import BASE_DIR, _safe, output_dir

log = logging.getLogger("dashboard.runner")

STAGES = ("acquire", "ingest", "detect", "report")

_RUNS = {}
_LOCK = threading.Lock()


def _now():
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


class ValidationError(ValueError):
    """Rejected before anything is spawned. The message goes to the user."""


def _check_identifier(value, field):
    value = (value or "").strip()
    if not value:
        raise ValidationError(f"{field} is required")
    # _safe() is what config uses to build evidence paths. If the sanitised
    # form differs, the input contains something that would land somewhere
    # other than where the UI claims -- reject rather than silently rewrite.
    if _safe(value) != value:
        raise ValidationError(
            f"{field} may only contain letters, digits, dot, dash and "
            f"underscore (got {value!r})")
    return value


def _check_tool(path, field, required):
    path = (path or "").strip()
    if not path:
        if required:
            raise ValidationError(f"{field} is required for this platform")
        return None
    resolved = Path(path).expanduser()
    if not resolved.is_file():
        raise ValidationError(f"{field}: no such file -- {resolved}")
    return str(resolved)


def build_stages(p):
    """The exact commands that will run. Also what --dry-run shows."""
    py = sys.executable
    entry = str(BASE_DIR / "main.py")
    case, host = p["case"], p["host"]
    out = []

    if p["platform"] == "linux":
        acquire = [py, entry, "acquire-linux", "--case", case, "--host", host,
                   "--uac", p["uac"], "--profile", p.get("profile")
                   or "ir_triage"]
        if p.get("avml"):
            acquire += ["--avml", p["avml"]]
        if p.get("compress"):
            acquire.append("--compress")
    else:
        acquire = [py, entry, "acquire", "--case", case, "--host", host,
                   "--source", p["source"]]
        if p.get("skip_memory"):
            acquire.append("--skip-memory")
    if p.get("dry_run"):
        acquire.append("--dry-run")
    out.append(("acquire", acquire))

    ingest = [py, entry, "ingest", "--case", case, "--host", host]
    if p.get("include_mft"):
        ingest.append("--include-mft")
    out.append(("ingest", ingest))

    detect = [py, entry, "detect", "--case", case, "--host", host]
    if p.get("yara"):
        detect.append("--yara")
    if not p.get("ioc"):
        detect.append("--no-ioc")
    out.append(("detect", detect))

    report = [py, entry, "report", "--case", case, "--host", host,
              "--analyst", p.get("analyst") or "unspecified"]
    if not p.get("pdf", True):
        report.append("--no-pdf")
    out.append(("report", report))

    return [(name, cmd) for name, cmd in out if name not in p.get("skip", ())]


def validate(form):
    """Normalise and check the form. Raises ValidationError with a message."""
    platform_name = (form.get("platform") or "windows").lower()
    if platform_name not in ("windows", "linux"):
        raise ValidationError("platform must be windows or linux")

    p = {
        "case": _check_identifier(form.get("case"), "Case ID"),
        "host": _check_identifier(form.get("host"), "Hostname"),
        "platform": platform_name,
        "analyst": (form.get("analyst") or "unspecified").strip()[:80],
        "yara": bool(form.get("yara")),
        "ioc": bool(form.get("ioc")),
        "pdf": bool(form.get("pdf")),
        "include_mft": bool(form.get("include_mft")),
        "skip_memory": bool(form.get("skip_memory")),
        "compress": bool(form.get("compress")),
        "dry_run": bool(form.get("dry_run")),
        "profile": (form.get("profile") or "ir_triage").strip(),
        "skip": tuple(s for s in (form.get("skip") or "").split(",") if s),
    }

    if platform_name == "linux":
        p["uac"] = _check_tool(form.get("uac"), "UAC path", required=True)
        p["avml"] = _check_tool(form.get("avml"), "AVML path", required=False)
    else:
        source = (form.get("source") or "").strip()
        if not source:
            raise ValidationError("Source volume is required (e.g. C:)")
        p["source"] = source

    return p


def active_for(case_id):
    with _LOCK:
        return next((r["id"] for r in _RUNS.values()
                     if r["case"] == case_id and r["status"] == "running"),
                    None)


def start(form):
    p = validate(form)

    # One run per case. Two pipelines writing the same case corrupt it, and
    # the failure is confusing enough that it is worth four lines to prevent.
    existing = active_for(p["case"])
    if existing:
        raise ValidationError(
            f"a run is already in progress for {p['case']} "
            f"(run {existing[:8]}). Wait for it or stop it first.")

    run_id = uuid.uuid4().hex
    log_dir = output_dir(p["case"])
    log_dir.mkdir(parents=True, exist_ok=True)
    log_path = log_dir / f"dashboard_run_{run_id[:8]}.log"

    stages = build_stages(p)
    run = {
        "id": run_id,
        "case": p["case"],
        "host": p["host"],
        "platform": p["platform"],
        "params": p,
        "status": "running",
        "started": _now(),
        "started_mono": time.monotonic(),
        "finished": None,
        "elapsed": 0.0,
        "log_path": str(log_path),
        "error": None,
        "proc": None,
        "stages": [{"name": n, "status": "pending", "elapsed": 0.0,
                    "cmdline": subprocess.list2cmdline(c)}
                   for n, c in stages],
    }
    with _LOCK:
        _RUNS[run_id] = run

    thread = threading.Thread(target=_execute, args=(run, stages), daemon=True)
    thread.start()
    return run_id


def _execute(run, stages):
    handle = open(run["log_path"], "w", encoding="utf-8", errors="replace")
    handle.write(f"# MiniDFIR run {run['id']}\n"
                 f"# case {run['case']}  host {run['host']}  "
                 f"platform {run['platform']}\n# started {run['started']}\n\n")
    handle.flush()

    try:
        for index, (name, cmd) in enumerate(stages):
            slot = run["stages"][index]
            slot["status"] = "running"
            began = time.monotonic()

            handle.write(f"\n{'=' * 72}\n== {name.upper()}\n"
                         f"{subprocess.list2cmdline(cmd)}\n{'=' * 72}\n")
            handle.flush()

            proc = subprocess.Popen(
                cmd, cwd=str(BASE_DIR), stdout=handle,
                stderr=subprocess.STDOUT, env={**os.environ,
                                               "PYTHONUNBUFFERED": "1"})
            run["proc"] = proc
            code = proc.wait()

            slot["elapsed"] = time.monotonic() - began
            run["elapsed"] = time.monotonic() - run["started_mono"]

            if code != 0:
                slot["status"] = "failed"
                run["status"] = "failed"
                run["error"] = (f"{name} exited {code} -- later stages were "
                                f"not run, because building a case on partial "
                                f"evidence would make every one of them look "
                                f"successful while analysing nothing.")
                handle.write(f"\n!! {name} exited {code}. Stopping.\n")
                handle.flush()
                return

            slot["status"] = "done"
            handle.write(f"\n-- {name} ok, {slot['elapsed']:.0f}s\n")
            handle.flush()

        run["status"] = "ok"

    except Exception as exc:                       # noqa: BLE001 - surfaced in UI
        run["status"] = "failed"
        run["error"] = f"{type(exc).__name__}: {exc}"
        handle.write(f"\n!! runner error: {exc}\n")
        log.exception("run %s failed", run["id"])
    finally:
        run["finished"] = _now()
        run["elapsed"] = time.monotonic() - run["started_mono"]
        run["proc"] = None
        for slot in run["stages"]:
            if slot["status"] in ("pending", "running") and run["status"] != "ok":
                slot["status"] = "skipped"
        handle.close()


def stop(run_id):
    run = _RUNS.get(run_id)
    if not run:
        return False
    proc = run["proc"]
    if proc and proc.poll() is None:
        proc.terminate()
        run["error"] = "stopped by the analyst"
        return True
    return False


def status(run_id):
    run = _RUNS.get(run_id)
    if not run:
        return None
    elapsed = (run["elapsed"] if run["status"] != "running"
               else time.monotonic() - run["started_mono"])
    return {
        "id": run["id"], "case": run["case"], "host": run["host"],
        "platform": run["platform"], "status": run["status"],
        "started": run["started"], "finished": run["finished"],
        "elapsed": round(elapsed), "error": run["error"],
        "stages": [dict(s, elapsed=round(s["elapsed"])) for s in run["stages"]],
        "report_html": str(output_dir(run["case"]) / "report.html"),
    }


def tail(run_id, offset=0, limit=200_000):
    """Bytes of the log after `offset`. The browser keeps its own cursor."""
    run = _RUNS.get(run_id)
    if not run:
        return {"offset": offset, "text": "", "eof": True}
    path = Path(run["log_path"])
    if not path.exists():
        return {"offset": offset, "text": "", "eof": False}

    size = path.stat().st_size
    if offset > size:                      # log rotated or truncated: restart
        offset = 0
    with open(path, "rb") as fh:
        fh.seek(offset)
        chunk = fh.read(limit)
    return {"offset": offset + len(chunk),
            "text": chunk.decode("utf-8", errors="replace"),
            "eof": run["status"] != "running"}


def recent(limit=10):
    with _LOCK:
        runs = sorted(_RUNS.values(), key=lambda r: r["started"], reverse=True)
    return [status(r["id"]) for r in runs[:limit]]
