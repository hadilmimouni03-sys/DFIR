# MiniDFIR

A lightweight DFIR and threat-hunting framework for endpoint investigation.

MiniDFIR takes an endpoint from **evidence to report in one command**: it
drives KAPE and WinPMEM to collect, parses the output into a normalised
SQLite timeline, runs 826 detection rules across YARA, Sigma and internal
correlations, maps findings to MITRE ATT&CK, and writes an analyst report.

Windows and Linux endpoints. Single machine, no server, no agent.

## What it does

| Stage | What happens |
|---|---|
| **acquire** | WinPMEM memory image, Volatility plugins, KAPE disk triage (Windows); AVML + UAC (Linux) |
| **ingest** | Parses ~40 artifact types into `artifacts` / `events` with a unified timeline |
| **detect** | 826 rules: internal YAML, translated Sigma, YARA, IOC feeds, cross-row correlations |
| **report** | HTML + PDF report, ATT&CK Navigator layer, CSV timeline, triage queue |

## Requirements

Python 3.10+, plus the external tools for the platform you investigate:

| Tool | Platform | Purpose |
|---|---|---|
| [KAPE](https://www.kroll.com/kape) | Windows | disk triage + EZ Tools parsing |
| [WinPMEM](https://github.com/Velocidex/WinPmem) | Windows | memory acquisition |
| [Volatility 3](https://github.com/volatilityfoundation/volatility3) | both | memory analysis |
| [UAC](https://github.com/tclahr/uac) | Linux | disk triage |
| [AVML](https://github.com/microsoft/avml) | Linux | memory acquisition |

None are bundled. MiniDFIR finds them via `.env`, a `tools\` folder, or PATH.

## Install

```powershell
git clone <your-repo-url> minidfir
cd minidfir
python -m venv .venv
.\.venv\Scripts\Activate.ps1

pip install -e ".[dashboard,ai]"

copy .env.example .env      # then edit it for this machine
minidfir doctor             # tells you what is still missing
```

`minidfir doctor` checks every external tool, that the data directories are
writable, and that the rulesets loaded. **Run it before every case** — it
takes a second and catches the failures that otherwise surface an hour into
a collection.

## Run a case

```powershell
minidfir init
minidfir rules --ruleset sigma yara        # fetch detection content, once
minidfir pipeline --case IR-2026-014 --host WKSTN-07 --source C: \
                  --yara --analyst "Your Name"
```

The report lands in `output\IR-2026-014\report.html`.

Linux:

```bash
minidfir pipeline --case IR-2026-014 --host web-01 --platform linux \
                  --uac /opt/uac/uac --avml /opt/avml/avml --analyst "Your Name"
```

Stages also run individually: `acquire`, `ingest`, `detect`, `report`.
Use `--skip` to resume a pipeline after a failure.

## Validate it against a known attack

```powershell
minidfir pipeline --case TEST-01 --host LAB-VM --source C: --simulate --yara
```

`--simulate` plants two documented attack chains **before** collecting, then
scores what fired against what was executed. The output is a detection-rate
table naming every technique that was missed.

⚠️ Run this on a **snapshot only**. It writes real persistence artifacts.

## Reading the results

- **Alerts** — critical/high findings and all correlations, grouped by rule.
  Read by **severity** and **Distinct**, not by raw Hits: one program
  unpacking 150 files into `%TEMP%` is one event, not 150.
- **Triage queue** — processes ranked by how many *distinct* rules flagged
  them. A ranking, not a verdict.
- **Collection gaps** — rules that could not fire because their artifact type
  is absent. "Not found" and "not collected" are different answers, and the
  report says which.

## Ask the evidence questions (optional)

```powershell
minidfir ask --case IR-2026-014 "what persistence was established, and when?"
minidfir ask --case IR-2026-014 --triage
```

Requires an AI backend. Set `DFIR_LLM_BACKEND=gemini` with a `GEMINI_API_KEY`,
or `ollama` for a fully local model. Default is `none`; everything else works
without it. The agent has **read-only** database access.

## Dashboard (optional)

```powershell
python -m dashboard
```

Serves on `127.0.0.1:8000` — localhost only, by design.

## Configuration

All settings are environment variables, documented in `.env.example`.
Precedence: shell environment → `.env` → built-in default.

Data defaults to `%LOCALAPPDATA%\MiniDFIR\` (Windows) or
`~/.local/share/minidfir/` (Linux). `EVIDENCE_ROOT` and `OUTPUT_DIR` accept
UNC paths to collect to a file server; `DATABASE_PATH` must stay on local
disk, since SQLite's WAL mode needs shared memory that network filesystems
do not provide.

## Detection content

Rules are fetched and version-pinned, not vendored:

```powershell
minidfir rules --status        # what is loaded, and from which commit
minidfir rules --refresh       # pull upstream updates
```

Sigma rules are translated to the internal format and filtered to the
techniques this framework maps. Third-party rulesets keep their own licences.

## Limitations

- Triage collection, not full disk imaging
- Runs on the endpoint; no remote collection
- Memory analysis needs Volatility symbols for the exact kernel build
- Detection depends on what was logged: no Sysmon, no process-creation rules