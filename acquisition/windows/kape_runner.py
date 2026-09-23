import logging
from datetime import datetime, timezone
from pathlib import Path

from acquisition.run_tool import (free_space_gb, hash_collection, is_admin, latest_run,
                                     run_tool, tool_version)
from config import KAPE_EXE_PATH, MFTECMD_PATH, evidence_dir
from database.database import register_evidence

log = logging.getLogger(__name__)

KAPE_TIMEOUT = 4 * 3600
MIN_KAPE_FREE_GB = 25


def run_kape(case_id, host, target_source, target="!SANS_Triage,Browsers",
             module="!EZParser", dry_run=False):
    
    base = evidence_dir(case_id, host, "windows")
    stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")

    raw_dest = base / "raw" / stamp
    parsed_dest = base / "parsed" / stamp
    raw_dest.mkdir(parents=True, exist_ok=True)
    parsed_dest.mkdir(parents=True, exist_ok=True)
    free = free_space_gb(base)
    if not dry_run and free < MIN_KAPE_FREE_GB:
        reason = (f"only {free:.1f} GB free at {base}; target {target} with "
                  f"module {module} needs about {MIN_KAPE_FREE_GB} GB. "
                  f"Refusing to start: KAPE fails PARTWAY THROUGH when it runs "
                  f"out of space, leaving a parsed/ folder that is missing "
                  f"whole artifact categories while looking complete.")
        log.error(reason)
        register_evidence(case_id, host, "kape", parsed_dest,
                          os_name="windows", status="failed", error=reason)
        return {"ok": False, "stderr": reason, "cmdline": "(not started)",
                "run": stamp, "raw_dest": raw_dest, "parsed_dest": parsed_dest,
                "files": 0, "sha256": None}

    command = [KAPE_EXE_PATH,
               "--tsource", target_source, "--tdest", str(raw_dest),
               "--target", target,
               "--module", module, "--mdest", str(parsed_dest),
               "--mflush"]

    started = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%fZ")
    version = None if dry_run else tool_version([KAPE_EXE_PATH])
    res = run_tool(command, timeout=KAPE_TIMEOUT, dry_run=dry_run)

    integrity = {"files": 0, "sha256": None}
    if res["ok"] and not dry_run and any(raw_dest.rglob("*")):
        integrity = hash_collection(raw_dest, base / "raw" / f"manifest_{stamp}.json")

    # KAPE exits 0 whether or not it actually copied anything. Run it without
    # Administrator and it silently collects ZERO files -- most of !SANS_Triage
    # is locked system files (event logs, registry hives, NTUSER.DAT) that an
    # unelevated process cannot open. Trusting the exit code alone marked that
    # as status="ok", so ingest, detect and the report all proceeded on an
    # empty case while claiming success at every stage. This happened on this
    # project's own CASE03 runs twice before the cause was found.
    ok = res["ok"] and not dry_run and integrity["files"] > 0
    if res["ok"] and not dry_run and integrity["files"] == 0:
        reason = ("KAPE exited 0 but copied 0 files" +
                  (" -- not running as Administrator: most SANS_Triage "
                   "targets are locked files an unelevated process cannot "
                   "read" if not is_admin() else
                   " -- target source may be wrong or empty"))
        log.error(reason)
        res = {**res, "ok": False, "stderr": reason}
    elif dry_run:
        ok = res["ok"]

    source_id = register_evidence(
        case_id, host, "kape", parsed_dest,
        sha256=integrity["sha256"], size_bytes=integrity.get("bytes"),
        acquired_utc=started, tool_version=version,
        tool_cmdline=res["cmdline"], os_name="windows",
        status="ok" if ok else "failed",
        error=None if ok else res["stderr"][:2000])

    return {**res, "run": stamp, "raw_dest": raw_dest,
            "parsed_dest": parsed_dest, "manifest": integrity.get("manifest"),
            "sha256": integrity["sha256"], "files": integrity["files"],
            "source_id": source_id}


def reparse_usn(case_id, host, run=None, dry_run=False):
    base = evidence_dir(case_id, host, "windows")
    raw = (base / "raw" / run) if run else latest_run(base / "raw")
    parsed = (base / "parsed" / run) if run else latest_run(base / "parsed")

    if not raw or not raw.is_dir():
        return {"ok": True, "skipped": "no raw collection"}

    usn = next(iter(sorted(raw.rglob("$J"))), None)
    mft = next(iter(sorted(raw.rglob("$MFT"))), None)
    if not usn:
        return {"ok": True, "skipped": "no $J found"}
    if not mft:
        log.warning("no $MFT found; USN parent paths will stay unresolved")
        return {"ok": True, "skipped": "no $MFT found"}

    out_dir = parsed / "FileSystem"
    out_dir.mkdir(parents=True, exist_ok=True)
    for old in out_dir.glob("*_MFTECmd_$J_Output.csv"):
        log.info("removing path-less USN output %s", old.name)
        if not dry_run:
            old.unlink()

    return run_tool([MFTECMD_PATH, "-f", str(usn), "-m", str(mft),
                     "--csv", str(out_dir)], timeout=3600, dry_run=dry_run)