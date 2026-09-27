import argparse
import logging
import subprocess
import sys
from pathlib import Path
import time
sys.path.insert(0, str(Path(__file__).resolve().parent))

from config import evidence_dir, output_dir  # noqa: E402

ONE_OF = {"ok": "[ ok ]", "warn": "[warn]", "miss": "[FAIL]"}


def setup_logging(case_id=None, verbose=False):
  
    handlers = [logging.StreamHandler(sys.stdout)]
    if case_id:
        out = Path(output_dir(case_id))
        out.mkdir(parents=True, exist_ok=True)
        handlers.append(logging.FileHandler(out / "minidfir.log", encoding="utf-8"))

    logging.basicConfig(
        level=logging.DEBUG if verbose else logging.INFO,
        format="%(asctime)s %(levelname)-7s %(name)-26s %(message)s",
        datefmt="%Y-%m-%d %H:%M:%S",
        handlers=handlers,
        force=True,        
    )


# --------------------------------------------------------------------------
# stages
# --------------------------------------------------------------------------
def cmd_init(args):
    from database.database import init_db
    init_db()
    print("database initialised")


def cmd_acquire(args):
    
    from acquisition.windows.kape_runner import reparse_usn, run_kape
    from acquisition.windows.volatility_runner import run_volatility
    from acquisition.windows.winpmem_runner import acquire_memory

    log = logging.getLogger("acquire")
    base = evidence_dir(args.case, args.host, "windows")
    results = {}

    if args.skip_memory:
        log.info("--skip-memory given, going straight to disk")
        mem = {"ok": True, "skipped": "by operator"}
    else:
        log.info("=== stage 1/3: memory (most volatile first) ===")
        mem = acquire_memory(args.case, args.host, dry_run=args.dry_run,
                             min_free_gb=args.min_free_gb)
    results["memory"] = mem

    if mem.get("ok") and mem.get("path"):
        log.info("=== stage 2/3: memory analysis ===")
        results["volatility"] = run_volatility(
            mem["path"], base / "volatility", case_id=args.case,
            host=args.host, os_name="windows", plugin_set=args.plugin_set,
            dry_run=args.dry_run)
    else:
        log.warning("skipping memory analysis: %s",
                    mem.get("stderr", "no dump produced"))

    log.info("=== stage 3/3: disk triage ===")
    kape = run_kape(args.case, args.host, args.source, target=args.target,
                    module=args.module, dry_run=args.dry_run)
    results["kape"] = kape

    if kape.get("ok"):
        # KAPE's !EZParser runs MFTECmd against $J WITHOUT the $MFT, so parent
        # directory paths stay unresolved and no path-based rule can fire on
        # filesystem events. Re-parse supplying the MFT.
        results["reparse_usn"] = reparse_usn(args.case, args.host,
                                             dry_run=args.dry_run)

    failed = [k for k, v in results.items() if isinstance(v, dict)
              and v.get("ok") is False]
    if failed:
        for name in failed:
            log.error("  %s: %s", name,
                      (results[name].get("stderr") or "no reason recorded")[:300])
        raise RuntimeError(
            f"acquisition stage(s) failed: {', '.join(failed)}. Later stages "
            f"were NOT run -- analysing partial evidence produces a report "
            f"that looks complete while examining almost nothing. Fix the "
            f"cause, then re-run with --skip for the stages that completed.")
    return results


def cmd_acquire_linux(args):
    log = logging.getLogger("acquire")

    if args.avml:
        log.info("=== stage 1/2: memory ===")
        from acquisition.linux.avml_runner import acquire_memory
        mem = acquire_memory(args.case, args.host, args.avml,
                             dry_run=args.dry_run, min_free_gb=args.min_free_gb,
                             compress=args.compress)
        if not mem.get("ok"):
            log.warning("memory acquisition failed: %s", mem.get("stderr"))
            log.warning("run tools/check_isf.py: without kernel debug symbols "
                        "for this exact build, a dump cannot be analysed anyway")
    else:
        log.info("no --avml given, skipping memory acquisition")

    log.info("=== stage 2/2: disk artifacts ===")
    from acquisition.linux.uac_runner import run_uac
    return run_uac(args.case, args.host, args.uac, profile=args.profile,
                   dry_run=args.dry_run)


def cmd_ingest(args):
   
    log = logging.getLogger("ingest")
    did_something = False

    lnx = evidence_dir(args.case, args.host, "linux")
    if lnx.exists():
        from ingestion.uac_ingestor import ingest_uac
        raw = lnx / "raw"
        archives = sorted(raw.glob("uac-*.tar.gz")) if raw.exists() else []
        target = archives[0] if archives else (raw if raw.exists() else None)
        if target:
            ingest_uac(target, args.case, args.host)
            did_something = True
        if (lnx / "volatility").exists():
            from ingestion.volatility_ingestor import ingest_volatility
            ingest_volatility(lnx / "volatility", args.case, args.host)

    win = evidence_dir(args.case, args.host, "windows")
    parsed = _latest(win / "parsed")
    if parsed:
        from ingestion.kape_ingestor import ingest_folder
        ingest_folder(parsed, args.case, args.host, include_mft=args.include_mft)
        did_something = True

    raw = _latest(win / "raw")
    if raw:
        from ingestion.browser_ingestor import ingest_browsers
        ingest_browsers(raw, args.case, args.host)

    if (win / "volatility").exists():
        from ingestion.volatility_ingestor import ingest_volatility
        ingest_volatility(win / "volatility", args.case, args.host)
        did_something = True

    if not did_something:
        log.error("nothing to ingest under %s or %s", win, lnx)
        return

    cmd_stats(args)


def _latest(parent):
  
    parent = Path(parent)
    if not parent.is_dir():
        return None
    runs = sorted((p for p in parent.iterdir() if p.is_dir()),
                  key=lambda p: p.name)
    return runs[-1] if runs else (parent if any(parent.iterdir()) else None)


def cmd_detect(args):
    
    log = logging.getLogger("detect")

   
    try:
        from detection.rules_manager import read_manifest
        bad = [f for f, r in (read_manifest().get("_validation") or {}).items()
               if r != "ok"]
        if bad:
            log.error("these rulesets do NOT compile and will silently match "
                      "nothing: %s", ", ".join(bad))
    except ImportError:
        pass

    from detection import engine
    engine.run(args.case, rules_dir=args.rules, host=args.host)

    try:
        from detection import correlate
        correlate.run_all(args.case, minutes=args.window)
    except ImportError:
        log.info("detection/correlate.py not present, skipping correlations")

    if not args.no_ioc:
        try:
            from detection import ioc
            result = ioc.run(args.case, host=args.host)
            if result["sources"]:
                log.info("IOC feeds applied: %s",
                         ", ".join(f"{x['name']} ({x.get('dated','?')})"
                                   for x in result["sources"]))
        except ImportError:
            log.info("detection/ioc.py not present, skipping IOC correlation")

    if args.yara and args.host:
        try:
            from detection.yara_scanner import scan_directory
       
            total = 0
            for os_name in ("windows", "linux"):
                raw_root = evidence_dir(args.case, args.host, os_name) / "raw"
                if not raw_root.is_dir():
                    continue
                runs = [d for d in sorted(raw_root.iterdir()) if d.is_dir()]
                for run in (runs or [raw_root]):
                    if not any(run.rglob("*")):
                        log.warning("yara: %s is empty, skipping", run.name)
                        continue
                    result = scan_directory(args.case, args.host, run)
                    total += result.get("scanned", 0)
            if total == 0:
                log.warning("yara: nothing was scanned. Either no evidence was "
                            "collected, or the acquisition directories are "
                            "empty -- this is NOT a clean result.")
        except ImportError as e:
            log.info("file YARA scan skipped: %s", e)

    print("\n  review:     python tools/triage.py --case " + args.case)
    print("  by process: python main.py clusters --case " + args.case)


def cmd_rules(args):

    from detection import rules_manager

    if args.status:
        rules_manager.status()
        return
    if args.validate:
        results = rules_manager.validate()
        if not results:
            print("yara-python not installed; cannot verify rulesets compile.")
            return
        for f, r in results.items():
            print(f"  [{'ok  ' if r == 'ok' else 'FAIL'}] {f}")
            if r != "ok":
                print(f"         {r}")
        return

    rules_manager.update(names=args.ruleset, fetch_remote=not args.no_fetch,
                         max_memory_rules=args.max_memory_rules,
                         translate=args.translate, verify_case=args.verify, refresh=args.refresh)
    print()
    rules_manager.status()
    if args.translate:
        print("\n  read the refusals before trusting the import:")
        print("    rules/sigma_refused.txt")
        print("  then re-validate:")
        print("    python -c \"from detection.engine import validate_rules; "
              "print(len(validate_rules()), 'valid')\"")


def cmd_register_memory(args):
  
    from acquisition.linux.avml_runner import register_dump
    return register_dump(args.case, args.host, args.dump,
                         acquired_utc=args.acquired)


def cmd_clusters(args):
   
    from detection.cluster import show
    show(args.case, host=args.host, top=args.top,
         min_rules=args.min_rules, verbose=args.verbose)


def cmd_coverage(args):
    
    from collections import defaultdict

    from detection.engine import coverage
    cov = coverage(args.case)
    print(f"\n  artifact types present:     {len(cov['artifact_types_present'])}")
    print(f"  rules that CAN fire:        {len(cov['runnable'])}")
    print(f"  rules with NOTHING to scan: {len(cov['blocked'])}\n")

    grouped = defaultdict(list)
    for rid, _title, types in cov["blocked"]:
        grouped[", ".join(types)].append(rid)
    for types, ids in sorted(grouped.items(), key=lambda kv: -len(kv[1])):
        print(f"  {len(ids):>3} rules need: {types[:56]}")
        print(f"       {', '.join(ids[:10])}{' ...' if len(ids) > 10 else ''}")

    print("\n  This IS the report's limitations section: each line is a")
    print("  capability the framework has that this evidence did not exercise.")



def cmd_stats(args):
    from database.database import stats
    s = stats(args.case)
    print(f"\n  evidence sources  {s.get('evidence', 0):>10,}")
    print(f"  artifacts         {s['artifacts']:>10,}")
    print(f"  timeline events   {s['events']:>10,}")
    print(f"  no timestamp      {s['no_timestamp']:>10,}   <- invisible in the timeline")
    print(f"  noise (hidden)    {s['noise']:>10,}")
    print(f"  detections        {s['detections']:>10,}")
    print(f"  span              {s['range'][0]}  ..  {s['range'][1]}")
    print("\n  artifact_type                        count")
    for t, n in s["by_type"][:30]:
        print(f"  {t:<36} {n:>8,}")


def cmd_timeline(args):
    from timeline.timeline_builder import get_timeline, show
    rows = get_timeline(args.case, layer=args.layer, host=args.host,
                        keyword=args.keyword, artifact_type=args.type,
                        flagged_only=args.flagged, limit=args.limit)
    show(rows)
    print(f"\n{len(rows):,} rows")


def cmd_report(args):
    out = Path(output_dir(args.case))
    from timeline.timeline_builder import export_csv, export_html

    export_html(args.case, out / "timeline.html",
                title=f"DFIR Timeline - {args.case}")
    export_csv(args.case, out / "timeline.csv",
               hide_noise=not args.include_noise)

    try:
        from mitre.attack_mapper import navigator_layer
        navigator_layer(args.case, out / "attack_navigator_layer.json")
    except ImportError:
        pass

    from reporting.report_generator import generate
    path = generate(args.case, out / "report.html", analyst=args.analyst,
                    host=args.host, pdf=args.pdf)
    print(f"\nreport: {path}")
    if args.pdf and path.with_suffix(".pdf").exists():
        print(f"pdf:    {path.with_suffix('.pdf')}")

    print(f"folder: {out}")


def cmd_ask(args):
    """Ask the evidence a question. Optional: the framework works without it."""
    from config import LLM_BACKEND

    if LLM_BACKEND == "none":
        print("No AI backend configured. This is OPTIONAL -- acquire, ingest,\n"
              "detect and report all work without it.\n\n"
              "  To enable (sends evidence data to a third-party API):\n"
              "    set DFIR_LLM_BACKEND=gemini\n"
              "    put GEMINI_API_KEY=... in .env\n")
        return 1

    from agent.hunt import ask, explain, recommend, triage
    if args.triage_rule:
        out = triage(args.triage_rule, args.case, verbose=args.verbose)
    elif args.explain:
        out = explain(args.explain, verbose=args.verbose)
    elif args.recommend:
        # the optional question becomes the focus: --recommend "the certutil activity"
        out = recommend(args.case, focus=args.question, verbose=args.verbose)
    elif args.question:
        out = ask(args.question, case_id=args.case, verbose=args.verbose)
    else:
        print("give a question in quotes, --recommend, --triage RULE_ID, "
              "or --explain ID")
        return 1
    print("\n" + out + "\n")
    return 0


def cmd_pipeline(args):
  
    log = logging.getLogger("pipeline")
    ns = argparse.Namespace

    # --simulate wraps the pipeline in ground truth: plant the attack chains
    # FIRST, then score what fired against them at the end. The plant must run
    # immediately before acquire -- with no reboot between -- or the memory
    # rules have no resident process to see. The manifest is the answer key.
    sim_script = str(Path(__file__).resolve().parent / "tests" /
                     "attack_chain_simulation.py")
    manifest = str(output_dir(args.case) / "sim_manifest.json")

    def _simulate(_a):
        cmd = [sys.executable, sim_script, "--run", "--case", args.case]
        if getattr(args, "dangerous", False):
            cmd.append("--dangerous")
        if subprocess.run(cmd, cwd=str(Path(__file__).resolve().parent)
                          ).returncode != 0:
            raise RuntimeError("attack simulation failed to plant -- stopping "
                               "before acquisition, since there would be "
                               "nothing to validate against")

    def _validate(_a):
        # Never fatal: a low detection score is a RESULT to read, not a
        # pipeline failure. The report still gets written.
        subprocess.run([sys.executable, sim_script, "--validate", manifest,
                        "--case", args.case],
                       cwd=str(Path(__file__).resolve().parent))

    stages = []
    if args.simulate:
        stages.append(("simulate", _simulate, None))
    if args.platform == "linux":
        if not args.uac:
            log.error("--uac is required with --platform linux")
            return 1
        acquire = ("acquire", cmd_acquire_linux, ns(
            case=args.case, host=args.host, uac=args.uac, avml=args.avml,
            profile=args.profile, compress=args.compress,
            min_free_gb=args.min_free_gb, dry_run=False))
    else:
        if not args.source:
            log.error("--source is required with --platform windows (e.g. C:)")
            return 1
        acquire = ("acquire", cmd_acquire, ns(
            case=args.case, host=args.host, source=args.source,
            target="!SANS_Triage,Browsers", module="!EZParser",
            plugin_set=args.plugin_set, min_free_gb=args.min_free_gb,
            skip_memory=args.skip_memory, dry_run=False))
    stages += [
        acquire,
        ("ingest", cmd_ingest, ns(
            case=args.case, host=args.host, include_mft=args.include_mft)),
        ("detect", cmd_detect, ns(
            case=args.case, host=args.host, rules=None, window=args.window,
            yara=args.yara, no_ioc=args.no_ioc)),
    ]
    if args.simulate:
        stages.append(("validate", _validate, None))
    stages.append(
        ("report", cmd_report, ns(
            case=args.case, host=args.host, analyst=args.analyst,
            include_noise=False, pdf=args.pdf)))

    skip = set(args.skip or [])
    for name, fn, stage_args in stages:
        if name in skip:
            log.info("-- skipping %s (--skip %s)", name, name)
            continue
        log.info("%s\n== %s\n%s", "=" * 70, name.upper(), "=" * 70)
        started = time.time()
        try:
            fn(stage_args)
        except Exception:
            log.exception("stage %r failed -- stopping here. Fix the problem, "
                          "then re-run with --skip for the stages that "
                          "already completed.", name)
            return 1
        log.info("-- %s ok, %.0fs", name, time.time() - started)

    print(f"\nreport: {output_dir(args.case)}/report.html")
    return 0

def cmd_doctor(args):

    import importlib.util
    import os
    import config

    problems = warnings = 0

    def line(state, label, detail="", hint=""):
        nonlocal problems, warnings
        print(f"  {ONE_OF[state]} {label:<16} {detail}")
        if state == "miss":
            problems += 1
        elif state == "warn":
            warnings += 1
        if hint and state != "ok":
            print(f"         -> {hint}")

    def tool(label, path, hint):
        if path and Path(path).exists():
            line("ok", label, path)
        elif path:
            line("miss", label, f"configured but missing on disk: {path}", hint)
        else:
            line("miss", label, "not found", hint)

    print(f"\n{'='*74}\n  minidfir doctor\n{'='*74}\n")
    print(f"  python           {sys.executable}")
    venv = sys.prefix != sys.base_prefix
    line("ok" if venv else "warn", "virtualenv",
         "active" if venv else "NOT ACTIVE",
         r"run .\.venv\Scripts\Activate.ps1 -- without it python-dotenv is "
         r"missing, .env is IGNORED, and every path below silently falls "
         r"back to a default")

    print("\n  -- external tools --------------------------------------------")
    if os.name == "nt":
        tool("KAPE", config.KAPE_EXE_PATH,
             r"set KAPE_PATH in .env, or put kape.exe in tools\KAPE\ "
             "-- disk triage is unavailable without it")
        tool("WinPMEM", config.WINPMEM_EXE_PATH,
             "set WINPMEM_PATH in .env -- memory acquisition is unavailable")
        tool("MFTECmd", config.MFTECMD_PATH,
             r"ships with KAPE at Modules\bin\ -- set KAPE_PATH and this "
             "resolves itself; needed for --include-mft")
    else:
        tool("UAC", config.UAC_PATH,
             "set UAC_PATH in .env -- disk triage is unavailable without it. "
             "https://github.com/tclahr/uac")
        tool("AVML", config.AVML_PATH,
             "set AVML_PATH in .env -- memory acquisition is unavailable. "
             "https://github.com/microsoft/avml")

    cmd = config.VOLATILITY_CMD
    if "-m" in cmd:
        have = importlib.util.find_spec("volatility3") is not None
        line("ok" if have else "miss", "volatility3",
             "python -m volatility3.cli" if have else "not installed",
             "pip install volatility3, or point VOL_PATH at a vol.py checkout")
    else:
        line("ok", "volatility3", " ".join(cmd))
    line("ok" if config.VOLATILITY_SYMBOLS_DIR.exists() else "warn",
         "vol symbols", str(config.VOLATILITY_SYMBOLS_DIR),
         "no symbol cache -- volatility will download per run, or fail offline")

    print("\n  -- data directories ------------------------------------------")
    print(f"       DFIR_DATA_DIR "
          f"{os.getenv('DFIR_DATA_DIR') or '(unset -- using per-user default)'}")
    for label, path in (("database dir", config.DATABASE_PATH.parent),
                        ("evidence", config.EVIDENCE_ROOT),
                        ("output", config.OUTPUT_DIR)):
        try:
            path.mkdir(parents=True, exist_ok=True)
            probe = path / ".minidfir_write_test"
            probe.write_text("x")
            probe.unlink()
            line("ok", label, str(path))
        except OSError as e:
            line("miss", label, f"{path}  [{type(e).__name__}]",
                 "not writable -- set DFIR_DATA_DIR to a path you own")

    if config.DATABASE_PATH.exists():
        mb = config.DATABASE_PATH.stat().st_size / 1e6
        try:
            from database.database import connection
            with connection() as conn:
                cases = conn.execute(
                    "SELECT COUNT(DISTINCT case_id) FROM evidence").fetchone()[0]
            line("ok", "database", f"{mb:,.0f} MB, {cases} case(s)")
        except Exception as e:
            line("miss", "database", f"unreadable: {type(e).__name__}",
                 "schema may be stale -- run: minidfir init")
    else:
        line("warn", "database", f"not created yet: {config.DATABASE_PATH}",
             "run: minidfir init")

    print("\n  -- detection content -----------------------------------------")
    yml = sorted(config.DETECTION_RULES_DIR.glob("*.y*ml"))
    line("ok" if yml else "miss", "YAML rules",
         f"{len(yml)} file(s) in {config.DETECTION_RULES_DIR}",
         "the detection engine has nothing to run")
    yar = sorted(config.YARA_RULES_DIR.rglob("*.yar*")) \
        if config.YARA_RULES_DIR.exists() else []
    have_yara = importlib.util.find_spec("yara") is not None
    line("ok" if yar and have_yara else "warn", "YARA",
         f"{len(yar)} rule file(s), yara-python "
         f"{'installed' if have_yara else 'MISSING'}",
         "only needed for --yara scans: pip install yara-python")

    print("\n  -- AI assistant (optional) -----------------------------------")
    backend = config.LLM_BACKEND
    if backend == "none":
        line("ok", "backend", "disabled -- `ask` is off, all else works")
    elif backend == "gemini":
        sdk = importlib.util.find_spec("google.genai") is not None
        line("ok" if sdk else "miss", "google-genai",
             "installed" if sdk else "missing", "pip install google-genai")
        key = os.getenv("GEMINI_API_KEY") or os.getenv("GOOGLE_API_KEY")
        line("ok" if key else "miss", "API key",
             f"present ({len(key)} chars)" if key else "GEMINI_API_KEY unset",
             "add GEMINI_API_KEY=... to .env -- never commit it")
        line("ok", "model", config.LLM_MODEL)
        print("         note: free tier is 20 requests/day and one question "
              "costs 3-5")
    elif backend in config.OPENAI_COMPATIBLE:
        cfg = config.OPENAI_COMPATIBLE[backend]
        key = os.getenv(cfg["key_env"])
        line("ok" if key else "miss", "API key",
             f"present ({len(key)} chars)" if key else f"{cfg['key_env']} unset",
             f"add {cfg['key_env']}=... to .env ; never commit it")
        line("ok", "model", config.LLM_MODEL)
        line("ok", "endpoint", cfg["base_url"])
    else:
        line("miss", "backend", f"unknown value {backend!r}",
             "expected: none | gemini | " + " | ".join(config.OPENAI_COMPATIBLE))

    print(f"\n{'='*74}")
    if problems:
        print(f"  {problems} problem(s), {warnings} warning(s) -- commands "
              f"needing the missing pieces will fail")
    elif warnings:
        print(f"  ready, with {warnings} warning(s)")
    else:
        print("  all checks passed")
    print()
    return 1 if problems else 0


def cmd_gui(args):
    """Launch the dashboard -- the GUI of the tool. Same data, same database
    as the CLI; it just drives the subcommands from a browser."""
    try:
        from dashboard.app import serve
    except ImportError as e:
        print("The dashboard needs extra packages that are not installed:\n"
              "    pip install fastapi uvicorn jinja2 python-multipart\n"
              "  (or, if you installed the tool as a package:\n"
              "    pip install \"minidfir[dashboard]\" )\n"
              f"\nimport error: {e}")
        return 1
    serve(port=args.port, open_browser=not args.no_browser)
    return 0


def build_parser():
    p = argparse.ArgumentParser(
        prog="minidfir", description=__doc__,
        formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("-v", "--verbose", action="store_true")
    sub = p.add_subparsers(dest="command", required=True)

    def case_args(sp, host_required=False):
        sp.add_argument("--case", required=True, help="case id, e.g. IR-2026-014")
        sp.add_argument("--host", required=host_required)

    sub.add_parser("init", help="create the database").set_defaults(
        func=cmd_init, case=None)
    sub.add_parser("doctor", help="check tools, paths and AI backend before a case"
    ).set_defaults(func=cmd_doctor, case=None)

    g = sub.add_parser("gui", help="launch the dashboard (the GUI of the tool)")
    g.add_argument("--port", type=int, default=8000)
    g.add_argument("--no-browser", action="store_true",
                   help="start the server but do not open a browser")
    g.set_defaults(func=cmd_gui, case=None)

    rl = sub.add_parser("rules", help="fetch and manage detection rulesets")
    rl.add_argument("--ruleset", nargs="*", default=None)
    rl.add_argument("--status", action="store_true")
    rl.add_argument("--validate", action="store_true")
    rl.add_argument("--no-fetch", action="store_true",
                    help="re-triage what is downloaded, do not pull")
    rl.add_argument("--max-memory-rules", type=int, default=None,
                    help="cap the memory ruleset. Default: NO CAP. YARA makes "
                         "one pass regardless of rule count, so a cap saves "
                         "little and risks dropping the rule that mattered.")
    rl.add_argument("--refresh", action="store_true",
                    help="pull upstream updates. Without this an already-"
                         "cloned ruleset is reused: the version is pinned in "
                         "the manifest, so re-cloning is minutes of network "
                         "for no benefit -- and a version that changes "
                         "silently means a finding from last week cannot be "
                         "reproduced")
 
    rl.add_argument("--translate", action="store_true",
                    help="also translate Sigma rules into "
                         "rules/yaml/sigma_derived.yaml")
    rl.add_argument("--verify", metavar="CASE",
                    help="verify translated rules against a real case; a rule "
                         "whose fields appear in no artifact is NOT written, "
                         "because it would scan normally and report zero")
    rl.set_defaults(func=cmd_rules, case=None)
    a = sub.add_parser("acquire", help="collect evidence (Windows)")
    case_args(a, host_required=True)
    a.add_argument("--source", required=True, help="volume or image, e.g. C:")
    a.add_argument("--target", default="!SANS_Triage,Browsers")
    a.add_argument("--module", default="!EZParser")
    a.add_argument("--plugin-set", default="core",
                   help="core | context | all | comma-separated")
    a.add_argument("--min-free-gb", type=float, default=None,
                   help="refuse to dump memory below this much free space")
    a.add_argument("--skip-memory", action="store_true")
    a.add_argument("--dry-run", action="store_true",
                   help="print the exact commands without running them")
    a.set_defaults(func=cmd_acquire)

    al = sub.add_parser("acquire-linux", help="collect evidence (Linux)")
    case_args(al, host_required=True)
    al.add_argument("--uac", required=True, help="path to the uac script")
    al.add_argument("--avml", help="path to avml (omit to skip memory)")
    al.add_argument("--profile", default="ir_triage")
    al.add_argument("--compress", action="store_true",
                    help="snappy-compress the image; Volatility reads it directly")
    al.add_argument("--min-free-gb", type=float, default=None)
    al.add_argument("--dry-run", action="store_true")
    al.set_defaults(func=cmd_acquire_linux)

    rm = sub.add_parser("register-memory",
                        help="record a dump acquired outside the framework")
    case_args(rm, host_required=True)
    rm.add_argument("--dump", required=True, help="path to the .lime or .raw")
    rm.add_argument("--acquired", help="acquisition time, ISO 8601 UTC")
    rm.set_defaults(func=cmd_register_memory)

    i = sub.add_parser("ingest", help="parse evidence into the database")
    case_args(i, host_required=True)
    i.add_argument("--include-mft", action="store_true",
                   help="ingest $MFT: large, but required for T1070.006")
    i.set_defaults(func=cmd_ingest)

    d = sub.add_parser("detect", help="run detection rules")
    case_args(d)
    d.add_argument("--rules", default=None, help="override the rules directory")
    d.add_argument("--window", type=int, default=60,
                   help="download->execute correlation window, minutes")
    d.add_argument("--yara", action="store_true", help="also scan files with YARA")
    d.add_argument("--no-ioc", action="store_true",
                   help="skip IOC correlation (useful while tuning rules)")
    d.set_defaults(func=cmd_detect)

    cl = sub.add_parser("clusters", help="group detections by process")
    case_args(cl)
    cl.add_argument("--top", type=int, default=15)
    cl.add_argument("--min-rules", type=int, default=2,
                    help="hide processes flagged by fewer distinct rules")
    cl.add_argument("--verbose", action="store_true")
    cl.set_defaults(func=cmd_clusters)

    cv = sub.add_parser("coverage", help="which rules can fire on this evidence")
    case_args(cv)
    cv.set_defaults(func=cmd_coverage)

    s = sub.add_parser("stats", help="database health after ingest")
    case_args(s)
    s.set_defaults(func=cmd_stats)

    t = sub.add_parser("timeline", help="query the timeline")
    case_args(t)
    t.add_argument("--layer", help="execution | persistence | files | logs | ...")
    t.add_argument("--type", help="filter by artifact_type")
    t.add_argument("--keyword", help="substring search in the description")
    t.add_argument("--flagged", action="store_true", help="only rows with detections")
    t.add_argument("--limit", type=int, default=100)
    t.set_defaults(func=cmd_timeline)

    r = sub.add_parser("report", help="generate the report and exports")
    case_args(r)
    r.add_argument("--analyst", default="unspecified")
    r.add_argument("--include-noise", action="store_true")
  
    r.add_argument("--no-pdf", dest="pdf", action="store_false",
                   help="skip the PDF and write only report.html. The HTML is "
                        "always written first, so a missing browser costs you "
                        "the PDF, never the report.")
    r.set_defaults(func=cmd_report)
    pl = sub.add_parser("pipeline",
                        help="acquire -> ingest -> detect -> report, one command")
    case_args(pl, host_required=True)
    pl.add_argument("--platform", choices=["windows", "linux"],
                    default="windows")
    pl.add_argument("--source", help="Windows: volume to triage, e.g. C:")
    pl.add_argument("--uac", help="Linux: path to the uac script")
    pl.add_argument("--avml", help="Linux: path to avml (omit to skip memory)")
    pl.add_argument("--profile", default="ir_triage", help="Linux: UAC profile")
    pl.add_argument("--compress", action="store_true",
                    help="Linux: snappy-compress the memory image")
    pl.add_argument("--analyst", default="unspecified")
    pl.add_argument("--plugin-set", default="core")
    pl.add_argument("--min-free-gb", type=float, default=None)
    pl.add_argument("--skip-memory", action="store_true")
    pl.add_argument("--include-mft", action="store_true")
    pl.add_argument("--window", type=int, default=60)
    pl.add_argument("--yara", action="store_true")
    pl.add_argument("--no-ioc", action="store_true")
    pl.add_argument("--no-pdf", dest="pdf", action="store_false",
                    help="skip the PDF at the report stage")
    pl.add_argument("--simulate", action="store_true",
                    help="plant the attack chains before acquiring and score "
                         "the detections against them after -- turns the run "
                         "into a self-validating test. Run on a SNAPSHOT.")
    pl.add_argument("--dangerous", action="store_true",
                    help="with --simulate, also plant techniques that create a "
                         "real privileged account (reversed by cleanup)")
    pl.add_argument("--skip", nargs="*",
                    choices=["simulate", "acquire", "ingest", "detect",
                             "validate", "report"],
                    help="stages already done, e.g. --skip acquire ingest")
    pl.set_defaults(func=cmd_pipeline)

    ak = sub.add_parser("ask", help="ask the evidence a question (AI, optional)")
    case_args(ak)
    ak.add_argument("question", nargs="?",
                    help="plain-English question, in quotes")
    ak.add_argument("--triage", dest="triage_rule", metavar="RULE_ID",
                    help="false-positive triage for one rule, e.g. MDF-0001")
    ak.add_argument("--explain", type=int, metavar="ARTIFACT_ID",
                    help="explain one finding in plain language")
    ak.add_argument("--recommend", action="store_true",
                    help="prioritised, evidence-backed recommendations for the "
                         "case (contain / investigate / collect / harden). "
                         "Add a quoted phrase to focus it on one behaviour.")
    ak.set_defaults(func=cmd_ask)

    cp = sub.add_parser("compare", help="diff detections between two cases")
    case_args(cp)
    cp.add_argument("--baseline", required=True, help="the clean case, e.g. CASE01")
    cp.set_defaults(func=cmd_compare)
    return p

def cmd_compare(args):
   
    from database.database import connection
    with connection() as conn:
        rows = conn.execute("""
            SELECT d.rule_id, d.rule_title,
                   SUM(a.case_id = ?) AS a_count,
                   SUM(a.case_id = ?) AS b_count
            FROM detections d JOIN v_artifacts a ON a.id = d.artifact_id
            WHERE a.case_id IN (?, ?)
            GROUP BY 1, 2 ORDER BY (b_count - a_count) DESC""",
            (args.baseline, args.case, args.baseline, args.case)).fetchall()

    if not rows:
        print(f"no detections for {args.baseline!r} or {args.case!r}")
        return 1

    more    = [r for r in rows if r[3] > r[2]]
    same    = [r for r in rows if r[2] and r[3] == r[2]]
    fewer   = [r for r in rows if r[2] and r[3] < r[2]]

    print(f"\n{'='*74}\n{args.baseline} vs {args.case}\n{'='*74}")
    print(f"\n  FIRED MORE on {args.case} ({len(more)} rule(s)):")
    for rid, title, a, b in more[:20]:
        print(f"    +{b-a:<5} {rid:<24} {str(title)[:42]}")
    print(f"\n  IDENTICAL on both -- environmental ({len(same)} rule(s)):")
    for rid, title, a, b in same[:10]:
        print(f"     {a:<5} {rid:<24} {str(title)[:42]}")
    if fewer:
        print(f"\n  FIRED FEWER ({len(fewer)} rule(s)) -- a rule cannot fire")
        print(f"  LESS because you ADDED an attack. A non-trivial list here")
        print(f"  means the two acquisitions are not a matched pair, only two")
        print(f"  snapshots of the same host at different times. Use the")
        print(f"  simulation's marker validation as ground truth instead.")
        for rid, title, a, b in fewer[:10]:
            print(f"    -{a-b:<5} {rid:<24} {str(title)[:42]}")
    return 0


def main():
    args = build_parser().parse_args()
    setup_logging(getattr(args, "case", None), args.verbose)
    try:
        return args.func(args) or 0
    except KeyboardInterrupt:
        logging.getLogger("main").warning("interrupted by operator")
        return 130
    return 0


if __name__ == "__main__":
    sys.exit(main())