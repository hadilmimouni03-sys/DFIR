import logging
from pathlib import Path

from acquisition.run_tool import run_tool
from config import VOLATILITY_CMD, VOLATILITY_SYMBOLS_DIR
from database.database import connection, register_evidence
from normalization.linux_vol_specs import LINUX_MALWARE_PLUGINS, LINUX_PLUGINS

log = logging.getLogger(__name__)

PLUGIN_TIMEOUT = 2 * 3600
YARA_TIMEOUT = 4 * 3600

try:
    from config import VOLATILITY_VERSION
except ImportError:
    VOLATILITY_VERSION = "volatility3 (version not recorded in config.py)"

WINDOWS_PLUGINS = {
    "pslist":  "windows.pslist.PsList",
    "psscan":  "windows.psscan.PsScan",
    "pstree":  "windows.pstree.PsTree",
    "netscan": "windows.netscan.NetScan",
    "cmdline": "windows.cmdline.CmdLine",
    "malfind": "windows.malfind.Malfind",
    "svcscan": "windows.svcscan.SvcScan",
}


PLUGIN_SETS = {
    "windows": {
        "core": WINDOWS_PLUGINS,
        "malware": {},
    },
    "linux": {
        "core":    LINUX_PLUGINS,
        "malware": LINUX_MALWARE_PLUGINS,
    },
}


ABUSED_IMAGES = {
    # Windows
    "powershell.exe", "pwsh.exe", "cmd.exe", "wscript.exe", "cscript.exe",
    "mshta.exe", "rundll32.exe", "regsvr32.exe", "explorer.exe",
    "svchost.exe", "winlogon.exe", "lsass.exe", "msbuild.exe",
    # Linux
    "bash", "sh", "zsh", "python3", "perl", "cron", "sshd", "systemd",
}

MAX_YARA_PIDS = 150


def select_plugins(os_name="windows", plugin_set="core"):

    groups = PLUGIN_SETS.get(os_name, PLUGIN_SETS["windows"])
    wanted = ["core", "malware"] if plugin_set == "all" \
        else [s.strip() for s in str(plugin_set).split(",") if s.strip()]

    plugins = {}
    for g in wanted:
        if g not in groups:
            log.warning("unknown plugin set %r for %s; valid: %s",
                        g, os_name, ", ".join(groups))
            continue
        if not groups[g]:
            log.info("no %s plugins defined for %s", g, os_name)
            continue
        plugins.update(groups[g])
    return plugins


def _check_specs(plugins):
 
    try:
        from normalization.specs import VOL_SPECS
    except ImportError:
        return
    missing = [k for k in plugins if k not in VOL_SPECS]
    if missing:
        log.warning("%d plugin(s) have no VOL_SPECS entry, so their output "
                    "will be ingested as NOTHING: %s",
                    len(missing), ", ".join(sorted(missing)))


def _base_cmd():
  
    cmd = list(VOLATILITY_CMD) + ["-q", "-r", "json"]
    if Path(VOLATILITY_SYMBOLS_DIR).is_dir():
        cmd += ["-s", str(VOLATILITY_SYMBOLS_DIR)]
    return cmd


# --------------------------------------------------------------------------
def run_volatility(dump_path, out_dir, case_id=None, host=None,
                   os_name="windows", plugins=None, plugin_set="core",
                   dry_run=False):
 
    out_dir = Path(out_dir)
    out_dir.mkdir(parents=True, exist_ok=True)

    if plugins is None:
        plugins = select_plugins(os_name, plugin_set)
    if not plugins:
        log.error("no plugins selected for os=%s set=%s", os_name, plugin_set)
        return {"results": {}, "failed": [], "out_dir": out_dir}

    _check_specs(plugins)
    log.info("running %d %s plugin(s) [%s]", len(plugins), os_name, plugin_set)

    results, failed = {}, []
    for name, plugin in plugins.items():
        target = out_dir / f"{name}.json"
        res = run_tool(_base_cmd() + ["-f", str(dump_path), plugin],
                       timeout=PLUGIN_TIMEOUT, stdout_path=target,
                       dry_run=dry_run)
        results[name] = res
        if res["ok"]:
            log.info("  %-22s ok (%.0fs)", name, res["seconds"])
        else:
            failed.append(name)
            log.warning("  %-22s FAILED: %s", name, (res["stderr"] or "")[:160])

            target.unlink(missing_ok=True)

    if case_id and host and not dry_run:
        register_evidence(
            case_id, host, "volatility", out_dir,
            tool_version=VOLATILITY_VERSION,
            tool_cmdline=f"{len(plugins)} plugins [{plugin_set}] against {dump_path}",
            os_name=os_name, status="ok" if not failed else "partial",
            error=None if not failed else f"plugins failed: {', '.join(failed)}")

    if failed:
        log.warning("%d of %d plugins failed. That gap belongs in the report's "
                    "limitations section, not in silence.", len(failed), len(plugins))
    return {"results": results, "failed": failed, "out_dir": out_dir,
            "plugins": list(plugins)}


# --------------------------------------------------------------------------
# YARA over process memory
# --------------------------------------------------------------------------
_PID_QUERY = """
SELECT DISTINCT json_extract(raw_data, '$.PID')
FROM {table}
WHERE case_id = ? AND host = ?
  AND (artifact_type = 'memory_injection'
       OR (artifact_type = 'memory_process'
           AND LOWER(COALESCE(json_extract(raw_data, '$.ImageFileName'),
                              json_extract(raw_data, '$.COMM'),
                              json_extract(raw_data, '$.Name'))) IN ({images})))
"""


def select_targets(case_id, host):
    
    images = sorted(ABUSED_IMAGES)
    placeholders = ",".join("?" * len(images))
    with connection() as conn:
        # case_id and host live on evidence in the normalised schema, so the
        # view is required there and harmless everywhere else
        objs = {r[0] for r in conn.execute("SELECT name FROM sqlite_master")}
        table = "v_artifacts" if "v_artifacts" in objs else "artifacts"
        rows = conn.execute(
            _PID_QUERY.format(table=table, images=placeholders),
            (case_id, host, *images)).fetchall()

    pids = sorted({int(p) for (p,) in rows if p not in (None, "")})
    log.info("yarascan targets: %d processes", len(pids))
    return pids


def run_yarascan(dump_path, out_dir, rules_file, pids=None, dry_run=False,
                 os_name="windows"):
    
    out_dir = Path(out_dir)
    out_dir.mkdir(parents=True, exist_ok=True)

    rules_file = Path(rules_file)
    if not rules_file.exists():
        log.warning("yarascan skipped: no rules at %s. Run `main.py rules "
                    "--update`, or check rules/yara/memory.yar exists.",
                    rules_file)
        return {"ok": True, "skipped": "rules file not found"}

    plugin = ("windows.vadyarascan.VadYaraScan" if os_name == "windows"
              else "linux.vmayarascan.VmaYaraScan")

    cmd = _base_cmd() + ["-f", str(dump_path), plugin,
                         "--yara-file", str(rules_file)]
    if pids:
        if len(pids) > MAX_YARA_PIDS:
            log.warning("%d target PIDs, capping at %d -- a very long argument "
                        "list can exceed the Windows command-line limit",
                        len(pids), MAX_YARA_PIDS)
            pids = pids[:MAX_YARA_PIDS]
        cmd += ["--pid"] + [str(p) for p in pids]
    else:
        log.warning("scanning ALL processes; this may exhaust memory on a "
                    "large dump. Pass pids= to scope it.")

    res = run_tool(cmd, timeout=YARA_TIMEOUT,
                   stdout_path=out_dir / "yarascan.json", dry_run=dry_run)

    if not res["ok"]:
        (out_dir / "yarascan.json").unlink(missing_ok=True)
        if "MemoryError" in (res["stderr"] or ""):
            log.error("yarascan ran out of memory. Narrow the PID list or use "
                      "a smaller ruleset -- memory.yar before the imported sets.")
    return res


def scan_memory(case_id, host, dump_path, out_dir, rules_file, dry_run=False,
                os_name="windows", scan_all_if_empty=False):
    
    pids = select_targets(case_id, host)
    if not pids:
        log.warning("no target processes found. Has the memory output been "
                    "ingested yet? (run `main.py ingest` first)")
        if not scan_all_if_empty:
            return {"ok": True, "skipped": "no target PIDs"}
    return run_yarascan(dump_path, out_dir, rules_file, pids=pids,
                        dry_run=dry_run, os_name=os_name)
