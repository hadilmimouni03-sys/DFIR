import json
import logging

log = logging.getLogger("agent.llm")

MAX_TURNS = 12 
MAX_TURNS_GEMINI = 6         # a runaway loop burns quota, or on CPU, an afternoon


def run_agent(system, prompt, declarations, dispatch,
              model=None, max_output_tokens=4000, verbose=False):
    """Dispatch to the configured backend. Returns the final text answer."""
    from config import LLM_BACKEND

    if LLM_BACKEND == "ollama":
        return _run_ollama(system, prompt, declarations, dispatch,
                           model, max_output_tokens, verbose)
    if LLM_BACKEND == "gemini":
        return _run_gemini(system, prompt, declarations, dispatch,
                           model, max_output_tokens, verbose)
    return f"unknown LLM_BACKEND {LLM_BACKEND!r} (expected: gemini | ollama)"


# --------------------------------------------------------------------------
# Gemini
# --------------------------------------------------------------------------
def _run_gemini(system, prompt, declarations, dispatch,
                model, max_output_tokens, verbose):
    from google import genai

    from config import LLM_MODEL
    client = genai.Client()

    # store=False: we own the history. Nothing is retained server-side.
    history = [{"type": "user_input",
                "content": [{"type": "text", "text": prompt}]}]

    for _turn in range(MAX_TURNS):
        try:
            interaction = client.interactions.create(
                model=model or LLM_MODEL,
                system_instruction=system,
                input=history,
                tools=declarations,
                store=False,
                generation_config={"max_output_tokens": max_output_tokens,
                                   "tool_choice": "auto"},
            )
        except Exception as e:           
            msg = str(e)
            if "429" in msg or "quota" in msg.lower():
                return ("Gemini free-tier quota exhausted (20 requests/day, "
                        "and one question costs 3-5 requests). Wait for the "
                        "daily reset, or switch to the local backend: set "
                        "DFIR_LLM_BACKEND=ollama in .env")
            return f"Gemini request failed: {type(e).__name__}: {msg[:300]}"

        for step in interaction.steps:
            history.append(step.model_dump())

        calls = [s for s in interaction.steps if s.type == "function_call"]
        if not calls:
            return interaction.output_text or "(no answer)"

        for call in calls:
            if verbose:
                log.info("  -> %s(%s)", call.name, str(call.arguments)[:160])
            history.append({
                "type": "function_result",
                "name": call.name,
                "call_id": call.id,
                "result": [{"type": "text",
                            "text": dispatch(call.name, call.arguments)}],
            })

    return _exhausted()


# --------------------------------------------------------------------------
# Ollama  (local, on the host)
# --------------------------------------------------------------------------
def _to_ollama_tools(declarations):
    """Gemini puts name/description/parameters at the top level; Ollama nests
    them under a 'function' key. Same content, different envelope -- so the
    declarations in tools.py stay canonical and only the envelope changes."""
    return [{"type": "function",
             "function": {"name": d["name"],
                          "description": d["description"],
                          "parameters": d["parameters"]}}
            for d in declarations]


def _run_ollama(system, prompt, declarations, dispatch,
                model, max_output_tokens, verbose):
    import requests

    from config import LLM_BASE_URL, LLM_MODEL
    url = LLM_BASE_URL.rstrip("/") + "/api/chat"
    tools = _to_ollama_tools(declarations)

    messages = [{"role": "system", "content": system},
                {"role": "user", "content": prompt}]

    for _turn in range(MAX_TURNS):
        try:
            # CPU inference on a 7B model is slow; a 10-minute read timeout is
            # normal here, not a hang.
            resp = requests.post(url, timeout=(10, 600), json={
                "model": model or LLM_MODEL,
                "messages": messages,
                "tools": tools,
                "stream": False,
                "options": {"num_predict": max_output_tokens},
            })
            resp.raise_for_status()
            body = resp.json()
        except requests.exceptions.ConnectionError:
            return (f"cannot reach Ollama at {LLM_BASE_URL}. On the host: is "
                    f"Ollama running, is OLLAMA_HOST=0.0.0.0:11434 set, and "
                    f"does the firewall allow port 11434 from this VM? Test "
                    f"with: curl.exe {LLM_BASE_URL}/api/tags")
        except requests.exceptions.Timeout:
            return ("Ollama timed out. A large model on CPU can exceed 10 "
                    "minutes per turn -- try a smaller model, or raise the "
                    "read timeout in agent/llm.py.")
        except requests.exceptions.RequestException as e:
            return f"Ollama request failed: {e}"

        message = body.get("message") or {}
        messages.append(message)

        calls = message.get("tool_calls") or []
        if not calls:
            return message.get("content") or "(no answer)"

        for call in calls:
            fn = call.get("function") or {}
            name = fn.get("name", "")
            args = fn.get("arguments") or {}
            # Some models return arguments as a JSON STRING rather than an
            # object. Parse rather than string-match.
            if isinstance(args, str):
                try:
                    args = json.loads(args)
                except json.JSONDecodeError:
                    args = {}
            if verbose:
                log.info("  -> %s(%s)", name, str(args)[:160])
            messages.append({"role": "tool",
                             "tool_name": name,
                             "content": dispatch(name, args)})

    return _exhausted()


def _exhausted():
    return (f"(stopped after {MAX_TURNS} turns without a final answer -- the "
            f"question may be too broad, or the model may be looping; try "
            f"narrowing it, or run with -v to see the tool calls)")