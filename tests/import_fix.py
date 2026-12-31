#!/usr/bin/env python3
"""Find dead code: unused imports, unused locals, unread module constants.

    python tests/import_fix.py
    python tests/import_fix.py --fix-imports      # remove unused imports in place

WHY THIS EXISTS ALONGSIDE A REAL LINTER
----------------------------------------
It catches the three things that accumulate fastest when files are edited
repeatedly over a long build, and it understands one thing a generic linter
does not: a module-level constant here is often an EXPORT. LINUX_VOL_SPECS
looks unused inside linux_vol_specs.py, because specs.py is what imports it.
Flagging that would train you to ignore the output.

The three:

  unused import     the code that used it moved, the import stayed
  unused local      a value unpacked from a tuple and never read -- this one
                    can hide real waste: triage.py was computing
                    COUNT(DISTINCT artifact_type) on every query and throwing
                    the result away
  dead constant     a table or tuple written for an approach that was then
                    implemented differently, e.g. _LOW_VALUE_META in
                    rules_manager.py, left behind when rule capping switched
                    from name-filtering to severity-ordering

A leading underscore means "deliberately unused" and is never reported, which
is the convention for `for a, _b, c in rows`.
"""
import argparse
import ast
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
SKIP_DIRS = {"__pycache__", ".git", "venv", ".venv", "env",
             "evidence", "output", "symbols", "intel", "node_modules"}


def py_files(root):
    for f in sorted(root.rglob("*.py")):
        if not any(part in SKIP_DIRS for part in f.parts):
            yield f


def analyse(path, all_sources):
    """Returns (syntax_error, unused_imports, unused_locals, dead_constants)."""
    text = path.read_text(encoding="utf-8", errors="replace")
    try:
        tree = ast.parse(text)
    except SyntaxError as e:
        return f"line {e.lineno}: {e.msg}", [], [], []

    # ---- names read anywhere in this file ---------------------------
    loads = set()
    for n in ast.walk(tree):
        if isinstance(n, ast.Name) and isinstance(n.ctx, ast.Load):
            loads.add(n.id)
        elif isinstance(n, ast.Attribute) and isinstance(n.value, ast.Name):
            loads.add(n.value.id)
    # names appearing in a string (e.g. __all__, getattr) count as used
    quoted = set(re.findall(r"['\"](\w+)['\"]", text))

    # ---- imports -----------------------------------------------------
    imports = {}
    for n in ast.walk(tree):
        if isinstance(n, ast.Import):
            for a in n.names:
                imports[a.asname or a.name.split(".")[0]] = n.lineno
        elif isinstance(n, ast.ImportFrom):
            for a in n.names:
                imports[a.asname or a.name] = n.lineno
    unused_imports = sorted(
        (k, v) for k, v in imports.items()
        if k not in loads and k not in quoted and not k.startswith("_"))

    # ---- locals ------------------------------------------------------
    unused_locals = []
    for fn in [n for n in ast.walk(tree)
               if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef))]:
        stored, read = {}, set()
        for n in ast.walk(fn):
            if isinstance(n, ast.Name):
                if isinstance(n.ctx, ast.Store):
                    stored.setdefault(n.id, n.lineno)
                else:
                    read.add(n.id)
            elif isinstance(n, ast.Attribute) and isinstance(n.value, ast.Name):
                read.add(n.value.id)
        unused_locals += [(f"{fn.name}(): {k}", line)
                          for k, line in stored.items()
                          if k not in read and not k.startswith("_")]

    # ---- module constants --------------------------------------------
    # A constant unread HERE may be an EXPORT. Only report it when no other
    # file in the project mentions the name either -- otherwise every specs
    # table would be flagged and the output would be worthless.
    assigned = {}
    for n in tree.body:
        if isinstance(n, ast.Assign):
            for t in n.targets:
                if isinstance(t, ast.Name) and t.id.isupper():
                    assigned[t.id] = n.lineno
        elif isinstance(n, ast.AnnAssign) and isinstance(n.target, ast.Name):
            if n.target.id.isupper():
                assigned[n.target.id] = n.lineno
        elif isinstance(n, ast.Assign):
            for t in n.targets:
                if isinstance(t, ast.Name) and t.id.startswith("_"):
                    assigned[t.id] = n.lineno

    # private module tables (_LEADING_UNDERSCORE, ALL_CAPS) are the ones worth
    # checking; a lowercase module variable is usually genuine state
    for n in tree.body:
        if isinstance(n, ast.Assign):
            for t in n.targets:
                if isinstance(t, ast.Name) and t.id.startswith("_") \
                        and t.id.upper() == t.id.lstrip("_").upper().rjust(len(t.id), "_"):
                    assigned.setdefault(t.id, n.lineno)

    dead_constants = []
    for name, line in sorted(assigned.items(), key=lambda kv: kv[1]):
        if name in loads or name in quoted:
            continue
        elsewhere = any(name in src for f, src in all_sources.items()
                        if f != path)
        if not elsewhere:
            dead_constants.append((name, line))

    return None, unused_imports, unused_locals, dead_constants


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--root", default=str(ROOT))
    ap.add_argument("--fix-imports", action="store_true",
                    help="delete unused import lines in place")
    args = ap.parse_args()

    root = Path(args.root)
    files = list(py_files(root))
    sources = {f: f.read_text(encoding="utf-8", errors="replace") for f in files}

    findings = 0
    for f in files:
        err, imports, locals_, constants = analyse(f, sources)
        rel = f.relative_to(root)

        if err:
            print(f"{rel}: SYNTAX ERROR {err}")
            findings += 1
            continue
        if not (imports or locals_ or constants):
            continue

        findings += 1
        print(f"\n{rel}")
        for name, line in imports:
            print(f"  line {line:>4}  unused import    {name}")
        for name, line in sorted(locals_, key=lambda kv: kv[1]):
            print(f"  line {line:>4}  unused local     {name}")
        for name, line in constants:
            print(f"  line {line:>4}  dead constant    {name}"
                  f"   (no file in the project reads it)")

        if args.fix_imports and imports:
            lines = sources[f].splitlines(keepends=True)
            for _name, line in sorted(imports, key=lambda kv: -kv[1]):
                if re.match(r"\s*(import|from)\s", lines[line - 1]):
                    lines[line - 1] = ""
            new = "".join(lines)
            try:
                ast.parse(new)          # validate BEFORE writing
                f.write_text(new, encoding="utf-8")
                print(f"         -> {len(imports)} import line(s) removed")
            except SyntaxError as e:
                print(f"         -> NOT written: the edit would break the "
                      f"file at line {e.lineno}")

    print(f"\n{findings} file(s) with findings" if findings
          else f"\nclean ({len(files)} files)")
    return 1 if findings else 0


if __name__ == "__main__":
    sys.exit(main())