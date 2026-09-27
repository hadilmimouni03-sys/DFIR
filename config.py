from pathlib import Path
import shutil
import sys
import os

BASE_DIR = Path(__file__).resolve().parent

try:
    from dotenv import load_dotenv
    load_dotenv(BASE_DIR / ".env")
except ImportError:
    if (BASE_DIR / ".env").exists():
        print("WARNING: .env found but python-dotenv is not installed -- "
              "the file is being IGNORED. Run: pip install python-dotenv",
              file=sys.stderr)          # python-dotenv is optional; environment variables still work

def _data_root():
   
    explicit = os.getenv("DFIR_DATA_DIR")
    if explicit:
        return Path(explicit)
    if os.name == "nt":
        base = os.getenv("LOCALAPPDATA") or (Path.home() / "AppData" / "Local")
        return Path(base) / "MiniDFIR"
    return Path(os.getenv("XDG_DATA_HOME", Path.home() / ".local" / "share")) / "minidfir"


DATA_ROOT = _data_root()
DATA_ROOT.mkdir(parents=True, exist_ok=True)

DATABASE_PATH = Path(os.getenv("DATABASE_PATH", DATA_ROOT / "database" / "dfir_db.db"))
DATABASE_PATH.parent.mkdir(parents=True, exist_ok=True)
EVIDENCE_ROOT = Path(os.getenv("EVIDENCE_ROOT", DATA_ROOT / "evidence"))
OUTPUT_DIR = Path(os.getenv("OUTPUT_DIR", DATA_ROOT / "output"))
WINPMEM_VERSION    = os.getenv("WINPMEM_VERSION", "go-winpmem 1.0-rc2")
VOLATILITY_VERSION = os.getenv("VOLATILITY_VERSION", "volatility3 2.28.0")  
KAPE_VERSION = os.getenv("KAPE_VERSION", "KAPE 1.3.0.2")   
AVML_VERSION = os.getenv("AVML_VERSION", "avml 0.14.0")
UAC_VERSION  = os.getenv("UAC_VERSION",  "uac 3.x")        

def _safe(name: str) -> str:
    keep = "-_. "
    cleaned = "".join(c if (c.isalnum() or c in keep) else "_" for c in str(name))
    return cleaned.strip().strip(".") or "unnamed"


def evidence_dir(case_id: str, host: str, os_name: str = "windows") -> Path:
    return EVIDENCE_ROOT / _safe(case_id) / _safe(host) / os_name


def output_dir(case_id: str) -> Path:
    return OUTPUT_DIR / _safe(case_id)


_OWN_MARKERS = ("\\evidence\\", "/evidence/", "\\output\\", "/output/")


def is_own_output(path) -> bool:
  
    if not path:
        return False
    p = str(path).lower().replace("/", "\\")
    root = str(EVIDENCE_ROOT).lower().replace("/", "\\")
    out = str(OUTPUT_DIR).lower().replace("/", "\\")
    if p.startswith(root) or p.startswith(out):
        return True
    return any(m.replace("/", "\\") in p for m in _OWN_MARKERS)


_RULESET_MARKERS = ("rules\\_sources\\", "rules\\yara\\",
                    "rules\\sigma\\", "rules\\yaml\\")


def is_own_ruleset(text) -> bool:
    if not text:
        return False
    t = str(text).lower().replace("/", "\\")
    return any(m in t for m in _RULESET_MARKERS)

TOOLS_DIR = Path(os.getenv("DFIR_TOOLS_DIR", BASE_DIR / "tools"))


def find_tool(env_var, *names, subdir=""):
    """Locate an external binary. Order: env var, bundled tools/, then PATH.

    Returns the resolved path string, or None if not found. None is a valid
    result -- the caller decides whether the tool is required for the action
    being run, and `minidfir doctor` reports what is missing rather than the
    framework dying on import.
    """
    explicit = os.getenv(env_var)
    if explicit and Path(explicit).exists():
        return str(Path(explicit))
    for name in names:
        bundled = TOOLS_DIR / subdir / name if subdir else TOOLS_DIR / name
        if bundled.exists():
            return str(bundled)
        found = shutil.which(name)
        if found:
            return found
    return None


KAPE_EXE_PATH = find_tool("KAPE_PATH", "kape.exe", subdir="KAPE") \
    or find_tool("KAPE_PATH", "kape.exe")
WINPMEM_EXE_PATH = find_tool(
    "WINPMEM_PATH", "winpmem.exe",
    "go-winpmem_amd64_1.0-rc2_signed.exe", "winpmem_mini_x64.exe")

MFTECMD_PATH = os.getenv("MFTECMD_PATH") or (
    str(Path(KAPE_EXE_PATH).parent / "Modules" / "bin" / "MFTECmd.exe")
    if KAPE_EXE_PATH else None) or shutil.which("MFTECmd.exe")


def _volatility_cmd():
    explicit = os.getenv("VOL_PATH")
    if explicit and Path(explicit).exists():
        return [sys.executable, explicit] if explicit.endswith(".py") else [explicit]
    exe = shutil.which("vol") or shutil.which("vol.py")
    if exe:
        return [exe]
    return [sys.executable, "-m", "volatility3.cli"]


VOLATILITY_CMD = _volatility_cmd()

VOLATILITY_SYMBOLS_DIR = Path(os.getenv("VOL_SYMBOLS", BASE_DIR / "symbols"))

UAC_PATH = find_tool("UAC_PATH", "uac") or str(
    BASE_DIR / "acquisition" / "linux" / "uac")
AVML_PATH = find_tool("AVML_PATH", "avml") or str(
    BASE_DIR / "acquisition" / "linux" / "avml")

RULES_DIR = BASE_DIR / "rules"
DETECTION_RULES_DIR = Path(os.getenv("DFIR_RULES", RULES_DIR / "YAML"))
YARA_RULES_DIR = RULES_DIR / "yara"
SIGMA_RULES_DIR = RULES_DIR / "sigma"
INTEL_DIR = BASE_DIR / "intel"
IOC_FEEDS_DIR = Path(os.getenv("IOC_FEEDS_DIR", RULES_DIR / "ioc_feeds"))

BATCH_SIZE = 5000
MAX_YARA_FILE_MB = 100

LLM_BACKEND = os.getenv("DFIR_LLM_BACKEND", "none")   # none | gemini | <compatible>
LLM_MODEL = os.getenv("DFIR_LLM_MODEL", "")            # blank -> the default below

# OpenAI-compatible providers. They all speak the same /chat/completions
# protocol (tools envelope, choices[0].message.tool_calls, tool_call_id), so
# ONE agent function handles all of them -- adding a provider is a row here,
# not new code. `key_env` names the .env variable holding that provider's key.
# `model` is only a default; override per run with DFIR_LLM_MODEL, and check
# the provider's dashboard for the exact current model id.
OPENAI_COMPATIBLE = {
    "cerebras": {"base_url": "https://api.cerebras.ai/v1",
                 "key_env": "CEREBRAS_API_KEY", "model": "gpt-oss-120b"},
    "mistral":  {"base_url": "https://api.mistral.ai/v1",
                 "key_env": "MISTRAL_API_KEY", "model": "mistral-small-latest"},
}

_LLM_DEFAULT_MODEL = {"gemini": "gemini-3.8-flash"}
_LLM_DEFAULT_MODEL.update({k: v["model"] for k, v in OPENAI_COMPATIBLE.items()})
if not LLM_MODEL:
    LLM_MODEL = _LLM_DEFAULT_MODEL.get(LLM_BACKEND, "")