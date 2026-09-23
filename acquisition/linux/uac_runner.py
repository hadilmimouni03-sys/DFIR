import logging
import os
from datetime import datetime, timezone
from pathlib import Path

from acquisition.run_tool import free_space_gb, is_admin, run_tool, sha256_file
from config import UAC_PATH, evidence_dir
from database.database import register_evidence

log = logging.getLogger(__name__)

# ir_triage on a busy host runs well past an hour; the old 3600 would have
# killed a collection that was working.
UAC_TIMEOUT = 4 * 3600

try:
    from config import UAC_VERSION
except ImportError:
    UAC_VERSION = "uac (version not recorded in config.py)"


def run_uac(case_id, host, uac_path=None, profile="ir_triage",
            min_free_gb=2.0, dry_run=False):
    uac = Path(uac_path or UAC_PATH)
    out_dir = evidence_dir(case_id, host, "linux") / "raw"
    out_dir.mkdir(parents=True, exist_ok=True)

    if os.name == "nt":
        msg = "UAC collects Linux artifacts and must run on the Linux target"
        log.error(msg)
        return {"ok": False, "stderr": msg, "path": None}

    if not uac.is_file():
        msg = (f"uac not found at {uac}. It is a shell script, not a package: "
               f"download a release from github.com/tclahr/uac, extract it, "
               f"and pass the path to the `uac` script with --uac")
        log.error(msg)
        return {"ok": False, "stderr": msg, "path": None}

    if not os.access(uac, os.X_OK):
        msg = f"{uac} is not executable: chmod +x {uac}"
        log.error(msg)
        return {"ok": False, "stderr": msg, "path": None}

    if not is_admin():
        msg = ("UAC needs root: /var/log, /etc/shadow and live process state "
               "are unreadable otherwise, and it would collect a partial set "
               "without saying so")
        log.error(msg)
        return {"ok": False, "stderr": msg, "path": None}

    free = free_space_gb(out_dir)
    if min_free_gb and free < min_free_gb:
        msg = (f"only {free:.1f} GB free at {out_dir}, want {min_free_gb:.1f} "
               f"GB -- UAC writes a staging tree before compressing it")
        log.error(msg)
        return {"ok": False, "stderr": msg, "path": None}

    # UAC names its own archive uac-<host>-<os>-<timestamp>.tar.gz, which is
    # exactly what cmd_ingest globs for. Let it, and find the new file
    # afterwards rather than renaming and breaking that contract.
    before = set(out_dir.glob("uac-*.tar.gz"))

    cmd = [str(uac), "-p", profile, str(out_dir.resolve())]
    acquired_utc = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%fZ")

    # cwd=uac.parent: UAC resolves its own profiles/ and artifacts/ relative
    # to the script, so run it from where it lives.
    res = run_tool(cmd, timeout=UAC_TIMEOUT, dry_run=dry_run, cwd=uac.parent)
    res["acquired_utc"] = acquired_utc

    if dry_run:
        res["path"] = None
        return res

    new = sorted(set(out_dir.glob("uac-*.tar.gz")) - before)
    archive = new[-1] if new else None

    if not res["ok"] or archive is None:
        err = (res.get("stderr") or "")[:500] or "uac produced no archive"
        log.error("uac failed: %s", err)
        register_evidence(case_id, host, "uac", out_dir,
                          tool_version=UAC_VERSION,
                          tool_cmdline=" ".join(cmd), os_name="linux",
                          status="failed", error=err)
        res.update({"ok": False, "path": None, "stderr": err})
        return res

    size = archive.stat().st_size
    log.info("hashing %s (%.1f MB)", archive.name, size / 1e6)
    digest = sha256_file(archive)
    log.info("%.1f MB, sha256=%s", size / 1e6, digest)

    source_id = register_evidence(case_id, host, "uac", archive, sha256=digest,
                                  size_bytes=size, acquired_utc=acquired_utc,
                                  tool_version=UAC_VERSION,
                                  tool_cmdline=" ".join(cmd), os_name="linux",
                                  status="ok")

    (archive.with_suffix(archive.suffix + ".sha256")).write_text(
        f"{digest}  {archive.name}\n", encoding="utf-8")

    res.update({"path": str(archive), "sha256": digest, "size_bytes": size,
                "source_id": source_id})
    return res