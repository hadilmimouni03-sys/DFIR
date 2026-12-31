"""MiniDFIR dashboard -- a web view over the evidence database.

    pip install fastapi uvicorn jinja2 python-multipart
    python -m dashboard            # then open http://127.0.0.1:8000

WHY SERVER-RENDERED, NOT A SINGLE-PAGE APP
------------------------------------------
Every page is HTML produced by Jinja from a SQL query. No React, no build
step, no npm, no JSON API to keep in sync with a client. The report generator
already produces HTML from the same database, so this reuses the skill and the
visual language instead of introducing a second stack. The only JavaScript in
the project is the ~60 lines that poll a running job.

WHY LOCALHOST, AND WHY THERE IS NO LOGIN
----------------------------------------
This process can read every artifact, command line and credential-adjacent
string recovered from a compromised machine, and the Run screen can start a
privileged acquisition. It binds to 127.0.0.1 and has no authentication --
not because auth is hard, but because an evidence database should not be
reachable over a network at all. Refusing to expose it is a stronger control
than a login form in front of it. That is a deliberate scope decision and it
belongs in the report as one.

The only endpoints that change anything are the three under /api/runs, and
they run the same CLI subcommands an analyst would type. Nothing here writes
to the evidence database directly.
"""
from fastapi.middleware.trustedhost import TrustedHostMiddleware
import json
import logging
import sys
from pathlib import Path

from fastapi import FastAPI, Form, HTTPException, Request
from fastapi.responses import FileResponse, HTMLResponse, JSONResponse, RedirectResponse
from fastapi.staticfiles import StaticFiles
from fastapi.templating import Jinja2Templates

from config import output_dir
from dashboard import agent_jobs, queries, runner

HERE = Path(__file__).resolve().parent
log = logging.getLogger("dashboard")

app = FastAPI(title="MiniDFIR", docs_url=None, redoc_url=None)
app.add_middleware(TrustedHostMiddleware,
                   allowed_hosts=["127.0.0.1", "localhost"])


@app.middleware("http")
async def block_cross_site(request: Request, call_next):
    if request.method == "POST":
        origin = request.headers.get("origin")
        if origin != f"http://{request.headers.get('host')}":
            return JSONResponse({"detail": "cross-site request blocked"},
                                status_code=403)
    return await call_next(request)
app.mount("/static", StaticFiles(directory=HERE / "static"), name="static")
templates = Jinja2Templates(directory=str(HERE / "templates"))

SEVERITIES = ("critical", "high", "medium", "low", "info")


def _shell(case_id, page):
    """The values base.html needs on every page: sidebar, topbar, nav state."""
    available = queries.cases()
    if case_id not in {c["case_id"] for c in available}:
        raise HTTPException(404, f"no such case: {case_id}")
    return available, {
        "all_cases": available,
        "case_id": case_id,
        "page": page,
        "analyst": "analyst",
        "ai_enabled": agent_jobs.available(),
        **queries.case_header(case_id),
    }


@app.get("/", response_class=HTMLResponse)
def index():
    available = queries.cases()
    if not available:
        return RedirectResponse("/run")
    return RedirectResponse(f"/case/{available[0]['case_id']}")


@app.get("/case/{case_id}", response_class=HTMLResponse)
def overview(request: Request, case_id: str):
    _, shell = _shell(case_id, "overview")
    data = queries.overview(case_id)
    return templates.TemplateResponse(request, "overview.html", {
        **shell, **data,
        "donut_slices": queries.donut(data["artifact_types"]),
    })


@app.get("/case/{case_id}/detections", response_class=HTMLResponse)
def detections(request: Request, case_id: str):
    _, shell = _shell(case_id, "detections")
    params = request.query_params
    selected = [s for s in params.getlist("sev") if s in SEVERITIES]
    search = (params.get("q") or "").strip()
    artifact_type = (params.get("type") or "").strip()

    data = queries.detections(case_id, tuple(selected), artifact_type, search)
    rule = params.get("rule")
    detail = queries.rule_detail(case_id, rule) if rule else None

    keep = [f"sev={s}" for s in selected]
    if search:
        keep.append(f"q={search}")
    if artifact_type:
        keep.append(f"type={artifact_type}")

    return templates.TemplateResponse(request, "detections.html", {
        **shell, **data,
        "selected_severities": selected,
        "search": search,
        "artifact_type": artifact_type,
        "detail": detail,
        "qs": "&".join(keep),
    })


@app.get("/case/{case_id}/triage", response_class=HTMLResponse)
def triage(request: Request, case_id: str, top: int = 15, min_rules: int = 2):
    _, shell = _shell(case_id, "triage")
    data = queries.triage(case_id, top=top, min_rules=min_rules)
    return templates.TemplateResponse(request, "triage.html", {
        **shell, **data, "min_rules": min_rules,
    })


@app.get("/case/{case_id}/coverage", response_class=HTMLResponse)
def coverage(request: Request, case_id: str):
    _, shell = _shell(case_id, "coverage")
    return templates.TemplateResponse(request, "coverage.html", {
        **shell,
        "matrix": queries.attack_matrix(case_id),
        "rulesets": queries.rulesets(),
        "gaps": queries.collection_gaps(case_id),
    })


# ---------------------------------------------------------------- artefacts
@app.get("/case/{case_id}/report.html")
def report_html(case_id: str):
    return _serve(case_id, "report.html", "text/html")


@app.get("/case/{case_id}/report.pdf")
def report_pdf(case_id: str):
    return _serve(case_id, "report.pdf", "application/pdf")


def _serve(case_id, filename, media_type):
    """Serve a generated artefact.

    The filename is a constant, never user input: the browser chooses where a
    download lands, the request never chooses where the server reads from.
    """
    path = output_dir(case_id) / filename
    if not path.is_file():
        raise HTTPException(404, f"{filename} has not been generated for "
                                 f"{case_id} yet -- run the report stage")
    return FileResponse(path, media_type=media_type, filename=path.name)


# --------------------------------------------------------------- run a job
@app.get("/run", response_class=HTMLResponse)
def run_page(request: Request, case: str = "", id: str = ""):
    available = queries.cases()
    case_id = case or (available[0]["case_id"] if available else "CASE01")

    shell = {"all_cases": available, "case_id": case_id, "page": "run",
             "analyst": "analyst", "hosts": [], "os": "", "span_start": "",
             "span_end": "", "last_import": "", "sources_total": 0,
             "ai_enabled": agent_jobs.available()}
    if available and case_id in {c["case_id"] for c in available}:
        _, shell = _shell(case_id, "run")

    return templates.TemplateResponse(request, "run.html", {
        **shell,
        "run_id": id or None,
        "prefill_case": case_id,
        "prefill_host": (shell["hosts"] or [""])[0],
        "prefill_analyst": "unspecified",
        "host_platform": "linux" if sys.platform.startswith("linux")
                         else "windows",
    })


@app.post("/api/runs")
async def api_start(request: Request):
    form = dict(await request.form())
    try:
        run_id = runner.start(form)
    except runner.ValidationError as exc:
        return JSONResponse({"detail": str(exc)}, status_code=400)
    log.info("started run %s for case %s", run_id[:8], form.get("case"))
    return {"id": run_id}


@app.get("/api/runs/{run_id}")
def api_status(run_id: str):
    state = runner.status(run_id)
    if state is None:
        raise HTTPException(404, "no such run (the server may have restarted)")
    return state


@app.get("/api/runs/{run_id}/log")
def api_log(run_id: str, offset: int = 0):
    return runner.tail(run_id, offset=max(offset, 0))


@app.post("/api/runs/{run_id}/stop")
def api_stop(run_id: str):
    return {"stopped": runner.stop(run_id)}


# --------------------------------------------------------------- AI chat
# A question runs as a background job (see agent_jobs): the tool loop takes
# 10-60s, too long for a request, so the browser starts it here and polls.
@app.post("/api/ask")
async def api_ask(request: Request):
    if not agent_jobs.available():
        return JSONResponse(
            {"error": "No AI backend configured. Set DFIR_LLM_BACKEND in .env."},
            status_code=400)
    form = await request.form()
    text = (form.get("text") or "").strip()
    if not text:
        return JSONResponse({"error": "empty question"}, status_code=400)
    case = (form.get("case") or "").strip() or None
    # The browser sends the last few turns so follow-ups have context. Bad JSON
    # is not worth failing a question over -- drop it and answer without it.
    try:
        history = json.loads(form.get("history") or "[]")
        history = [(str(q)[:600], str(a)[:1500]) for q, a in history][-3:]
    except Exception:
        history = []
    job_id = agent_jobs.start(case, text, history)
    log.info("agent question on %s: %.60s", case, text)
    return {"id": job_id}


@app.get("/api/ask/{job_id}")
def api_ask_status(job_id: str):
    job = agent_jobs.status(job_id)
    if not job:
        raise HTTPException(404, "no such job (the server may have restarted)")
    return {"status": job["status"], "answer": job["answer"]}


def _warm():
    """Build the expensive caches before anyone clicks anything.

    Parsing the ruleset and walking ATT&CK coverage costs about half a minute
    on a full case. Doing it lazily means whoever opens the dashboard first
    waits thirty seconds at a blank page and assumes it is broken. Doing it in
    a background thread at startup means they wait for the server to be ready
    instead, which is a wait people understand.
    """
    try:
        for case in queries.cases()[:2]:
            cid = case["case_id"]
            queries.case_header(cid)
            queries.overview(cid)
            queries.attack_matrix(cid)
            queries.collection_gaps(cid)
            log.info("warmed %s", cid)
    except Exception:
        log.warning("cache warm-up failed; pages will build on first view",
                    exc_info=True)


def serve(port=8000, open_browser=False):
    """Run the dashboard. If open_browser, launch the browser AFTER the caches
    are warm -- opening it before warm-up finishes lands on a page that hangs
    for ~30s while rules and ATT&CK coverage build, which looks broken."""
    import threading
    import webbrowser

    import uvicorn

    logging.basicConfig(level=logging.INFO,
                        format="%(levelname)-7s %(name)s  %(message)s")
    url = f"http://127.0.0.1:{port}"
    log.info(url)
    log.info("warming caches in the background (rules + ATT&CK coverage)")

    def warm_then_open():
        _warm()
        if open_browser:
            log.info("ready -- opening %s", url)
            try:
                webbrowser.open(url)
            except Exception:               # a headless box has no browser
                log.info("open %s in a browser", url)

    threading.Thread(target=warm_then_open, daemon=True).start()
    uvicorn.run(app, host="127.0.0.1", port=port, log_level="warning")


def main():
    # `python -m dashboard [port]` -- raw server, no auto-open (dev path).
    port = int(sys.argv[1]) if len(sys.argv) > 1 else 8000
    serve(port=port, open_browser=False)


if __name__ == "__main__":
    main()
