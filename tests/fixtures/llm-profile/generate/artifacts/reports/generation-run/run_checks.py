"""Record actual local checks of this draft; no independent content review."""
from datetime import datetime, timezone
import hashlib
import importlib.metadata
import json
import os
from pathlib import Path
import subprocess
import sys

ROOT = Path(__file__).resolve().parents[2]
RUN = ROOT / "reports/generation-run"
environment = os.environ.copy()
environment.update(PYTHONDONTWRITEBYTECODE="1", PYTHONNOUSERSITE="1", PYTHONIOENCODING="utf-8")
commands = [
    ["tools/verify_package.py", "--out", "reports/package-check.json"],
    ["tools/check_profile.py", "drafts/profile.json", "--out", "reports/structural-check.json"],
    ["reports/generation-run/check_generation_outputs.py"],
]
record = {
    "purpose": "actual_generation_tool_runs_only", "started_at": datetime.now(timezone.utc).isoformat(),
    "cwd": str(ROOT), "python_executable": sys.executable, "python_version": sys.version,
    "installed_packages": {}, "commands": [], "content_review": "not_performed", "activation_allowed": False,
}
for line in (ROOT / "context/requirements-lock.txt").read_text().splitlines():
    name, expected = line.split("==")
    actual = importlib.metadata.version(name)
    if actual != expected:
        raise RuntimeError(f"Dependency mismatch: {name} expected={expected} actual={actual}")
    record["installed_packages"][name] = actual
log = []
for index, arguments in enumerate(commands, 1):
    argv = [sys.executable, "-X", "utf8", *arguments]
    started = datetime.now(timezone.utc).isoformat()
    result = subprocess.run(argv, cwd=ROOT, env=environment, capture_output=True,
                            text=True, encoding="utf-8", timeout=120)
    entry = {"argv": argv, "started_at": started, "finished_at": datetime.now(timezone.utc).isoformat(),
             "exit_code": result.returncode, "stdout": result.stdout, "stderr": result.stderr}
    record["commands"].append(entry)
    log.append("COMMAND " + json.dumps(argv, ensure_ascii=False) + "\nEXIT " + str(result.returncode)
               + "\nSTDOUT\n" + result.stdout + "\nSTDERR\n" + result.stderr)
record["finished_at"] = datetime.now(timezone.utc).isoformat()
record["status"] = "passed" if all(r["exit_code"] == 0 for r in record["commands"]) else "failed"
record["output_artifacts"] = []
for path in ["drafts/profile.json", "drafts/generation-report.json", "reports/package-check.json",
             "reports/structural-check.json", "reports/generation-output-check.json"]:
    record["output_artifacts"].append({"path": path, "sha256": hashlib.sha256((ROOT / path).read_bytes()).hexdigest()})
(RUN / "commands.json").write_text(json.dumps(record, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
(RUN / "commands.log").write_text("\n\n".join(log), encoding="utf-8")
print(json.dumps({"status": record["status"], "exit_codes": [x["exit_code"] for x in record["commands"]]}))
raise SystemExit(0 if record["status"] == "passed" else 1)
