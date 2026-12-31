# MiniDFIR

A lightweight digital forensics and incident response (DFIR) framework for investigating a single Windows or Linux endpoint, from evidence collection to the final report.

MiniDFIR runs established forensic tools (KAPE, WinPMEM, Volatility 3, UAC, AVML), normalises their output into one SQLite database, applies detection rules, maps the findings to MITRE ATT&CK, and generates an analyst report.

Developed by Hadil Mimouni as an internship project.

## Contents

- [Features](#features)
- [Architecture](#architecture)
- [Requirements](#requirements)
- [Installation](#installation)
- [Usage](#usage)
- [Detection content](#detection-content)
- [Dashboard](#dashboard)
- [AI assistant](#ai-assistant-optional)
- [Configuration](#configuration)
- [Testing](#testing)
- [Limitations](#limitations)
- [Credits and licences](#credits-and-licences)

## Features

- **Acquisition:** memory image and disk triage, with SHA-256 hashes and tool details recorded for each source.
- **Unified timeline:** event logs, registry, Prefetch, Amcache, USN journal, browser history, memory and Linux artifacts in one database, with timestamps in UTC.
- **Four detection methods:** YAML rules, YARA, IOC feeds, and correlations that compare several artifacts.
- **ATT&CK mapping:** technique mapping and a layer file for ATT&CK Navigator.
- **Reporting:** HTML and PDF reports, a CSV timeline, and a list of rules that could not run because their evidence was not collected.
- **Self-validation:** an optional attack simulation that measures which techniques were detected.
- **Web dashboard:** overview, detections, triage queue, ATT&CK coverage, and a page to launch a collection.

## Architecture

![MiniDFIR architecture](design/architecture.png)

### Data flow

```mermaid
flowchart TD
    subgraph ACQ["1. Acquisition"]
        WIN["Windows<br/>WinPMEM, Volatility 3, KAPE"]
        LIN["Linux<br/>AVML, UAC"]
    end

    subgraph ING["2. Ingestion"]
        PARSE["Parsers and normalisation"]
    end

    DB[("SQLite<br/>evidence, artifacts,<br/>events, detections")]

    subgraph DET["3. Detection"]
        YAML["YAML and translated Sigma rules"]
        YARA["YARA scanner"]
        IOC["IOC matching"]
        CORR["Correlations"]
    end

    subgraph OUT["4. Output"]
        REP["HTML and PDF report"]
        NAV["ATT&CK Navigator layer"]
        CSV["Timeline"]
        WEB["Dashboard"]
        AI["AI assistant, read-only"]
    end

    WIN --> PARSE
    LIN --> PARSE
    PARSE --> DB
    DB <--> DET
    DB --> OUT
```

### Database

| Table | Content |
|---|---|
| `evidence` | One row per acquired source: case, host, tool, hash, status |
| `artifacts` | One row per parsed item, with its original fields stored as JSON |
| `events` | One row per timestamp; an artifact can have several |
| `detections` | One row per rule match, with the field and value that matched |

Host and case are stored only in `evidence`. The views `v_artifacts`, `v_timeline` and `v_detections` join the tables for queries.

### Project structure

```text
acquisition/     Runs KAPE, WinPMEM, Volatility, UAC and AVML
ingestion/       Reads tool output and loads it into the database
normalization/   Field mappings, timestamp handling, Linux parsers
database/        Schema and data access
detection/       Rule engine, Sigma translator, YARA, IOC, correlations
mitre/           ATT&CK techniques, tactics and coverage
timeline/        Timeline queries and export
reporting/       Report generation and case summary
dashboard/       FastAPI web interface
agent/           Optional AI assistant
rules/           YAML rules, YARA rules and IOC feeds
tests/           Automated tests, diagnostics and attack simulation
main.py          Command-line interface
config.py        Paths and settings
```

## Requirements

- Python 3.12 or later
- Administrator (Windows) or root (Linux) rights to collect evidence
- Microsoft Edge or Google Chrome for PDF export
- The external tools for the platform being investigated:

| Tool | Platform | Purpose |
|---|---|---|
| [KAPE](https://www.kroll.com/kape) | Windows | Disk triage and artifact parsing |
| [WinPMEM](https://github.com/Velocidex/WinPmem) | Windows | Memory acquisition |
| [Volatility 3](https://github.com/volatilityfoundation/volatility3) | Windows | Memory analysis |
| [UAC](https://github.com/tclahr/uac) | Linux | Disk triage |
| [AVML](https://github.com/microsoft/avml) | Linux | Memory acquisition |

These tools are not included. Volatility 3 can be installed with `pip install volatility3`. MiniDFIR looks for them in `.env`, then in the `tools` folder, then in `PATH`.

## Installation

Windows (PowerShell):

```powershell
git clone https://github.com/hadilmimouni03-sys/DFIR minidfir
cd minidfir
python -m venv .venv
.\.venv\Scripts\Activate.ps1
pip install -e ".[dashboard,ai]"
copy .env.example .env
```

Linux:

```bash
git clone https://github.com/hadilmimouni03-sys/DFIR minidfir
cd minidfir
python3 -m venv .venv
source .venv/bin/activate
pip install -e ".[dashboard,ai]"
cp .env.example .env
```

Set the tool paths in `.env`, then create the database, download the rules and check the setup:

```bash
minidfir init
minidfir rules --ruleset sigmahq dfir_report --translate
minidfir doctor
```

`minidfir doctor` checks the external tools, data folders, rules and optional AI settings. Run it before each case.

## Usage

### Full investigation

Windows:

```powershell
minidfir pipeline --case IR-2026-014 --host WKSTN-07 --source C: --yara --analyst "Your Name"
```

Linux:

```bash
minidfir pipeline --case IR-2026-014 --host web-01 --platform linux --uac /opt/uac/uac --avml /opt/avml/avml --analyst "Your Name"
```

If a stage fails, fix the cause and skip the stages already completed:

```bash
minidfir pipeline --case IR-2026-014 --host WKSTN-07 --source C: --skip acquire ingest
```

### Main commands

| Command | Purpose |
|---|---|
| `acquire`, `acquire-linux` | Collect evidence |
| `ingest` | Parse evidence into the database |
| `detect` | Run the detection methods |
| `report` | Generate the report and exports |
| `timeline` | Search the timeline |
| `clusters` | Rank processes by the number of distinct rules matched |
| `coverage` | Show which rules can run on the collected evidence |
| `compare` | Compare detections between two cases |
| `gui` | Open the dashboard |

Run `minidfir <command> --help` to see the options.

### Output

Each case has its own folder inside the output directory:

| File | Content |
|---|---|
| `report.html`, `report.pdf` | Investigation report |
| `timeline.html`, `timeline.csv` | Event timeline |
| `attack_navigator_layer.json` | Layer for ATT&CK Navigator |
| `minidfir.log` | Execution log |

## Detection content

| Source | Content |
|---|---|
| Built-in YAML rules | 89 rules for Windows, Linux and memory artifacts |
| [SigmaHQ](https://github.com/SigmaHQ/sigma) | Several hundred rules translated to the internal format |
| YARA | Built-in memory rules and rules from [The DFIR Report](https://github.com/The-DFIR-Report/Yara-Rules) |
| Correlations | 8 checks, including hidden processes, unexpected parents and download followed by execution |
| IOC feeds | Hashes, IP addresses and domains from files in `rules/ioc_feeds` |

The Sigma import keeps high and critical rules for the ATT&CK techniques the project covers. A rule that cannot be translated exactly is refused, and the reason is saved in `rules/sigma_refused.txt`.

```bash
minidfir rules --status                                               # installed versions
minidfir rules --ruleset sigmahq dfir_report --refresh --translate    # update
```

## Dashboard

```bash
minidfir gui
```

The dashboard opens at `http://127.0.0.1:8000`. It has no login and only listens on the local machine, so it should not be exposed to a network.

## AI assistant (optional)

The assistant answers questions about a case using read-only database access.

```bash
minidfir ask --case IR-2026-014 "What persistence was established, and when?"
minidfir ask --case IR-2026-014 --triage MDF-0001
minidfir ask --case IR-2026-014 --recommend
```

It is disabled by default. To enable it, set `DFIR_LLM_BACKEND` to `ollama`, `gemini`, `cerebras` or `mistral` in `.env` and add the matching key. For Ollama, `OLLAMA_API_KEY` can be any value.

### Local or cloud model

A local LLM is the recommended choice for real investigations, because the evidence never leaves the analyst's machine. The development machine for this project did not have enough RAM to run a suitable local model, so the assistant was built and used with cloud APIs instead. An Ollama backend is available for local models, but it has not been tested for the same reason.

> **Privacy:** with a cloud API, evidence data such as file paths and command lines is sent to a third-party service. Use it only with test data, or when the case owner has authorised it.

## Configuration

Settings are environment variables, documented in `.env.example`. Shell variables take priority over `.env`, which takes priority over the defaults.

| Variable | Purpose |
|---|---|
| `DFIR_DATA_DIR` | Base folder for the database, evidence and output |
| `EVIDENCE_ROOT`, `OUTPUT_DIR` | Separate evidence and output folders; network shares are supported |
| `DATABASE_PATH` | Database file; must be on a local disk |
| `KAPE_PATH`, `WINPMEM_PATH`, `VOL_PATH` | Windows tool paths |
| `UAC_PATH`, `AVML_PATH` | Linux tool paths |

By default, data is stored in `%LOCALAPPDATA%\MiniDFIR` on Windows and `~/.local/share/minidfir` on Linux.

## Testing

```bash
pip install pytest
python -m pytest -q
```

To test detection from end to end, run the pipeline with `--simulate`. It performs known attack techniques before the collection, then reports which ones were detected and missed.

```powershell
minidfir pipeline --case TEST-01 --host LAB-VM --source C: --simulate --yara
```

> **Warning:** use `--simulate` only on a virtual machine with a snapshot. It creates real persistence artifacts.

## Limitations

- Collects triage data, not a full disk image.
- Must run on the endpoint; remote collection is not supported.
- On Linux, the pipeline acquires memory but does not run Volatility on it.
- Memory analysis requires Volatility symbols that match the system.
- Detection depends on the available logs. Many process rules need Sysmon.
- The AI assistant depends on a cloud API; local models are not supported yet.
- The Ollama (local model) backend has not been tested.
- Findings are leads for an analyst to verify, not final conclusions.

## Credits and licences

- Sigma rules: SigmaHQ, Detection Rule License 1.1
- YARA rules: The DFIR Report; see the licence in its repository
- IOC data: abuse.ch MalwareBazaar
- Technique names: MITRE ATT&CK
- Chatbot icon: [Icons8](https://icons8.com)

External tools and rulesets keep their own licences.