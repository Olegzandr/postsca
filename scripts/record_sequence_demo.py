"""Record the native stdout of one packaged event-order demo and its trace projection."""
import argparse
from contextlib import contextmanager
import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
from uuid import uuid4

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
from postsca.external_inputs import validate_trace
from postsca.go_runner import GoRunner
from postsca.target_context import build_target_binary, context_identity


FIXTURE = ROOT / "tests/fixtures/stage6-sequence"
APIS = ("ledger", "palette")
MODES = ("forward", "reverse", "intermediate", "partial", "interval", "outside-interval",
         "different-objects", "different-streams", "unordered", "first-only", "last-only", "repeat")


def write_json(path, value):
    path.write_text(json.dumps(value, indent=2, ensure_ascii=False) + "\n", encoding="utf-8", newline="\n")


@contextmanager
def recording_session(api, go, cache):
    if api not in APIS:
        raise ValueError("Unknown packaged demo")
    app = FIXTURE / api
    runner = GoRunner(app, go=go, cache=cache)
    identity = context_identity(runner)
    with tempfile.TemporaryDirectory(dir=runner.env["GOTMPDIR"]) as tmp:
        exe = Path(tmp) / "event-demo.exe"
        if build_target_binary(runner, exe) != identity["build_id"]:
            raise ValueError("Executable changed during recording preparation")
        yield exe, identity, runner
    if context_identity(runner) != identity:
        raise ValueError("Selected sources or executable changed during recording")


def record(session, mode, output):
    if mode not in MODES:
        raise ValueError("Unknown fixture case")
    exe, identity, runner = session
    output.mkdir(parents=True, exist_ok=True)
    run_id = uuid4().hex
    argv = [str(exe), mode, run_id]
    done = subprocess.run(argv, cwd=runner.project, capture_output=True, timeout=30)
    (output / "native.stderr").write_bytes(done.stderr)
    digest = hashlib.sha256(done.stdout).hexdigest()
    source = output / (digest + ".json")
    source.write_bytes(done.stdout)
    write_json(output / "native-command.json", {"argv": argv, "exit_code": done.returncode,
               "cwd": str(runner.project), "stdout": source.name, "build_id": identity["build_id"]})
    done.check_returncode()
    payload = json.loads(done.stdout)
    if (payload["run_id"] != run_id or payload["build_id"] != identity["build_id"]
            or payload["target_id"] != identity["target_id"]):
        raise ValueError("Native run does not identify the scheduled target, executable and invocation")
    doc = {"protocol_version": "2.0.0", **payload, "snapshot_id": identity["snapshot_id"],
           "provenance": {"source": "postsca.go.events/v1", "locator": "sha256:" + digest}}
    if errors := validate_trace(doc):
        raise ValueError(errors)
    write_json(output / "trace.json", doc)
    return doc


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--api", choices=APIS, required=True)
    parser.add_argument("--case", choices=MODES, required=True)
    parser.add_argument("--go", default=os.environ.get("POSTSCA_GO", "go"))
    parser.add_argument("--cache", type=Path, default=Path(".postsca-cache"))
    parser.add_argument("--out", type=Path, required=True)
    options = parser.parse_args()
    with recording_session(options.api, options.go, options.cache) as session:
        record(session, options.case, options.out)
    write_json(options.out / "build-commands.json", session[2].commands)
