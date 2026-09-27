import json
import logging

log = logging.getLogger("agent.llm")

MAX_TURNS = 12
MAX_TURNS_GEMINI = 6         # a runaway loop burns quota


def run_agent(system, prompt, declarations, dispatch,
              model=None, max_output_tokens=4000, verbose=False):
    """Dispatch to the configured backend. Returns the final text answer."""
    from config import LLM_BACKEND, OPENAI_COMPATIBLE

    if LLM_BACKEND == "gemini":
        return _run_gemini(system, prompt, declarations, dispatch,
                           model, max_output_tokens, verbose)
    if LLM_BACKEND in OPENAI_COMPATIBLE:
        return _run_openai_compatible(LLM_BACKEND, system, prompt, declarations,
                                      dispatch, model, max_output_tokens, verbose)
    allowed = " | ".join(["gemini", *OPENAI_COMPATIBLE])
    return f"unknown LLM_BACKEND {LLM_BACKEND!r} (expected: {allowed})"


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
                        "daily reset, or switch backend: set "
                        "DFIR_LLM_BACKEND=mistral in .env")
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
# OpenAI-compatible providers  (Cerebras, Mistral, ...)
# --------------------------------------------------------------------------
def _to_tool_envelope(declarations):
    """Gemini puts name/description/parameters at the top level; the
    OpenAI-compatible APIs nest them under a 'function' key. Same content,
    different envelope -- so the declarations in tools.py stay canonical and
    only the envelope changes here."""
    return [{"type": "function",
             "function": {"name": d["name"],
                          "description": d["description"],
                          "parameters": d["parameters"]}}
            for d in declarations]


def _run_openai_compatible(provider, system, prompt, declarations, dispatch,
                           model, max_output_tokens, verbose):
    """One agent loop for every OpenAI-compatible backend. The provider only
    supplies a base URL, a key env-var name and a default model; the protocol
    is identical -- reply under choices[0].message, and each tool result must
    echo back the call_id or the model cannot match it to its request."""
    import os

    import requests

    from config import LLM_MODEL, OPENAI_COMPATIBLE

    cfg = OPENAI_COMPATIBLE[provider]
    label = provider.capitalize()
    key = os.getenv(cfg["key_env"])
    if not key:
        return (f"{cfg['key_env']} is not set. Add it to .env to use the "
                f"{label} backend.")

    url = cfg["base_url"].rstrip("/") + "/chat/completions"
    headers = {"Authorization": f"Bearer {key}",
               "Content-Type": "application/json"}
    tools = _to_tool_envelope(declarations)

    messages = [{"role": "system", "content": system},
                {"role": "user", "content": prompt}]

    for _turn in range(MAX_TURNS):
        try:
            resp = requests.post(url, headers=headers, timeout=(10, 120), json={
                "model": model or LLM_MODEL,
                "messages": messages,
                "tools": tools,
                "tool_choice": "auto",
                "max_tokens": max_output_tokens,
            })
            if resp.status_code == 401:
                return f"{label} rejected the API key (401). Check {cfg['key_env']} in .env."
            if resp.status_code in (400, 404) and "model" in resp.text.lower():
                return (f"{label} does not recognise model {model or LLM_MODEL!r}. "
                        f"Check the exact model id in the {label} dashboard and "
                        f"set DFIR_LLM_MODEL in .env. (server said: {resp.text[:200]})")
            if resp.status_code == 429:
                return (f"{label} rate limit hit (429). Wait and retry, or "
                        f"switch backend: set DFIR_LLM_BACKEND=gemini in .env")
            resp.raise_for_status()
            body = resp.json()
        except requests.exceptions.ConnectionError:
            return (f"cannot reach {label} at {cfg['base_url']}. Check the VM "
                    f"has internet and the URL is correct.")
        except requests.exceptions.Timeout:
            return f"{label} timed out after 120s. Retry, or try a smaller model."
        except requests.exceptions.RequestException as e:
            return f"{label} request failed: {e}"

        # OpenAI shape: the reply is choices[0].message, NOT a top-level message.
        choices = body.get("choices") or []
        if not choices:
            return f"(no answer -- {label} returned no choices)"
        message = choices[0].get("message") or {}
        messages.append(message)

        calls = message.get("tool_calls") or []
        if not calls:
            return message.get("content") or "(no answer)"

        for call in calls:
            fn = call.get("function") or {}
            name = fn.get("name", "")
            args = fn.get("arguments") or {}
            # Arguments come back as a JSON STRING; parse it.
            if isinstance(args, str):
                try:
                    args = json.loads(args)
                except json.JSONDecodeError:
                    args = {}
            if verbose:
                log.info("  -> %s(%s)", name, str(args)[:160])
            # The tool result MUST echo the call_id (OpenAI protocol).
            messages.append({"role": "tool",
                             "tool_call_id": call.get("id"),
                             "name": name,
                             "content": dispatch(name, args)})

    return _exhausted()


def _exhausted():
    return (f"(stopped after {MAX_TURNS} turns without a final answer -- the "
            f"question may be too broad, or the model may be looping; try "
            f"narrowing it, or run with -v to see the tool calls)")
