"""Run one explicitly selected local Go executable with compiler statement-presence coverage."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import tempfile
import uuid

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from postsca.external_inputs import validate_trace
from postsca.go_runner import GoRunner
from postsca.operation_trace import covered_binary


def source_identity(runner):
    runner.trace_context = {}
    with runner.open_session() as session:
        identity = session.trace_identity
    if not identity or not identity["target_id"]:
        raise ValueError("Trace recording requires exactly one executable Go package")
    return identity


def record(project, go, package, tags, out, evidence):
    runner = GoRunner(project, go=go, package=package, tags=tags)
    runner.build_helper()
    source = source_identity(runner)
    with tempfile.TemporaryDirectory(dir=runner.env["GOTMPDIR"]) as tmp:
        work = Path(tmp)
        exe = work / "observed.exe"
        binary = covered_binary(runner, exe)
        counters = work / "counters"
        counters.mkdir()
        cmd = [str(exe)]
        completed = subprocess.run(cmd, cwd=project, env={**runner.target_env, "GOCOVERDIR": str(counters)},
                                   stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=120)
        completed.check_returncode()
        if len(list(counters.glob("covmeta.*"))) != 1 or len(list(counters.glob("covcounters.*"))) != 1:
            raise ValueError("A complete trace requires coverage files for exactly one binary and process")
        output = work / "presence.cover"
        runner.run([runner.go, "tool", "covdata", "textfmt", "-i=" + str(counters), "-o=" + str(output)],
                   project, env=runner.env)
        raw = output.read_bytes()
    if source_identity(runner) != source:
        raise ValueError("Parsed project changed while recording")

    # A counter hit is evidence of at least one execution, not timestamps,
    # a total ordering, individual arguments or the number of distinct calls.
    lines = raw.decode("utf-8").splitlines()
    if not lines or lines[0] != "mode: set":
        raise ValueError("Expected Go set-mode counters")
    counters_by_kind = {}
    for line in lines[1:]:
        match = re.fullmatch(r"(.+:\d+\.\d+),\d+\.\d+ \d+ (\d+)", line)
        if not match:
            raise ValueError(f"Invalid Go coverage block: {line}")
        key = "go-cover:" + match[1]
        if key in counters_by_kind:
            raise ValueError("Ambiguous coverage block start: " + key)
        counters_by_kind[key] = int(match[2])
    if not counters_by_kind:
        raise ValueError("Empty coverage output")
    trace = {"protocol_version": "2.0.0", **source, "build_id": binary, "run_id": uuid.uuid4().hex,
             "provenance": {"source": "go.coverage.set/v1", "locator": "sha256:" + hashlib.sha256(raw).hexdigest()},
             "streams": ["go-coverage"], "objects": [], "events": [], "order": [],
             "coverage": [{"stream": "go-coverage", "event_kinds": sorted(counters_by_kind),
                           "completeness": "complete", "window": {"kind": "whole_run"}}]}
    for key, count in sorted(counters_by_kind.items()):
        if count:
            trace["events"].append({"id": f"hit-{len(trace['events'])}", "kind": key, "stream": "go-coverage", "objects": []})
    if errors := validate_trace(trace):
        raise ValueError(errors)
    out.parent.mkdir(parents=True, exist_ok=True)
    out.with_name(hashlib.sha256(raw).hexdigest() + ".cover").write_bytes(raw)
    out.write_text(json.dumps(trace, indent=2) + "\n", encoding="utf-8", newline="\n")
    if evidence:
        evidence.mkdir(parents=True, exist_ok=True)
        (evidence / "presence.cover").write_bytes(raw)
        (evidence / "recording.json").write_text(json.dumps({"run_id": trace["run_id"], "command": cmd,
            "exit_code": completed.returncode, "build_id": binary, "trace_sha256": hashlib.sha256(out.read_bytes()).hexdigest(),
            "commands": runner.commands}, indent=2) + "\n", encoding="utf-8")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--project", type=Path, required=True)
    parser.add_argument("--out", type=Path, required=True)
    parser.add_argument("--evidence", type=Path)
    parser.add_argument("--go", default=os.environ.get("POSTSCA_GO", "go"))
    parser.add_argument("--package", default=".")
    parser.add_argument("--tags", default="")
    args = parser.parse_args()
    record(args.project.resolve(), args.go, args.package, list(filter(None, args.tags.split(","))), args.out, args.evidence)
