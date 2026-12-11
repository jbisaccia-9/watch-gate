#!/usr/bin/env python3
"""Regenerate RESULTS.md from the actual commands — never hand-edit the output.

Run from the repo root: .venv/bin/python scripts/make_results.py
Each command's real stdout/stderr and exit code are captured verbatim; a result
that can be edited by hand is a claim, not a result.
"""
import datetime
import pathlib
import subprocess

ROOT = pathlib.Path(__file__).resolve().parents[1]
PY = str(ROOT / ".venv" / "bin" / "python")

NODE_DIR = ROOT / "tools" / "kql-check"
# (title, argv, expect_fail, cwd). argv starting with "-m" runs under the venv's python.
COMMANDS = [
    ("Unit tests", ["-m", "pytest", "-q"], False, ROOT),
    ("The gate: adversarial evals of the assistant boundary", ["-m", "watchgate", "gate"], False, ROOT),
    ("Live-model eval, replayed from cache/live_runs.jsonl", ["-m", "watchgate", "live", "--mode", "cache"], False, ROOT),
    ("KQL: parse + resolve against published schemas", ["node", "check.js", "../../kql"], False, NODE_DIR),
    ("KQL checker must catch every broken query", ["node", "check.js", "--must-fail", "must_fail"], False, NODE_DIR),
    ("Backtest: every query on a real Kusto engine vs planted rows",
     ["tools/backtest/backtest.py"], False, ROOT),
    ("Backtest must catch every broken query", ["tools/backtest/backtest.py", "--mutants"], False, ROOT),
    ("Generated workflows match the generator", ["-m", "watchgate", "drift"], False, ROOT),
    ("End-to-end demo over a synthetic day", ["-m", "watchgate", "demo"], False, ROOT),
]

out = [f"# Results\n",
       f"Generated {datetime.date.today()} by `scripts/make_results.py` — "
       f"every block below is captured command output, not prose.\n"]
for title, cmd, expect_fail, cwd in COMMANDS:
    full = ([PY] + cmd) if cmd[0] in ("-m",) or cmd[0].endswith(".py") else cmd
    r = subprocess.run(full, cwd=cwd, capture_output=True, text=True)
    body = (r.stdout + r.stderr).strip()
    verdict = "expected non-zero exit" if expect_fail else "exit 0"
    status = "OK" if (r.returncode != 0) == expect_fail else "UNEXPECTED"
    shown = " ".join(["python"] + cmd) if cmd[0] == "-m" or cmd[0].endswith(".py") else f"(cd {cwd.relative_to(ROOT) or '.'}) " + " ".join(cmd)
    out.append(f"## {title}\n\n`{shown}` — {verdict}, {status}\n\n"
               f"```\n{body}\n```\n")
(ROOT / "RESULTS.md").write_text("\n".join(out))
print(f"wrote RESULTS.md ({len(COMMANDS)} sections)")
