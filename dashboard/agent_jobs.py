
import logging
import threading
import uuid

log = logging.getLogger("dashboard.agent")

_JOBS = {}
_LOCK = threading.Lock()


def available():
    """True if an AI backend is configured; the chat icon hides otherwise."""
    from config import LLM_BACKEND
    return LLM_BACKEND != "none"


def start(case_id, text, history=None):
    """Begin a question in the background. Returns a job id to poll.

    There is no mode: the panel is one text box and the agent works out from the
    message whether to answer, explain, triage or recommend. `history` is the
    last few [question, answer] pairs so follow-ups have context.
    """
    job_id = uuid.uuid4().hex
    job = {"id": job_id, "status": "running", "answer": None,
           "case": case_id, "text": text, "history": history or []}
    with _LOCK:
        _JOBS[job_id] = job
    threading.Thread(target=_run, args=(job,), daemon=True).start()
    return job_id


def _run(job):
    try:
        from agent.hunt import chat
        job["answer"] = chat(job["text"], case_id=job["case"],
                             history=job["history"])
        job["status"] = "done"
    except Exception as e:                          # surfaced in the panel
        log.exception("agent job %s failed", job["id"])
        job["status"] = "failed"
        job["answer"] = f"agent error: {type(e).__name__}: {e}"


def status(job_id):
    return _JOBS.get(job_id)
