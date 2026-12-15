"""Record the bundled benign, finite control experiment on its two own Go APIs."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import uuid

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
from postsca.control_experiment import DESIGN, parse, validate_doc, validate_rows
from postsca.go_runner import GoRunner
from postsca.operation_trace import covered_binary


VARIANTS = ("direct", "suffix", "literal", "rights-unknown", "partial", "confounded")
APP = ROOT / "tests/fixtures/stage3-control/app"


def record(out, go):
    out.mkdir(parents=True, exist_ok=True)
    runner = GoRunner(APP, go=go, package=".")
    runner.build_helper()
    runner.trace_context = {}
    with runner.open_session() as session:
        identity = session.trace_identity
    with tempfile.TemporaryDirectory(dir=runner.env["GOTMPDIR"]) as tmp:
        work = Path(tmp)
        exe = work / "trial-driver.exe"
        build_id = covered_binary(runner, exe)
        commands = []
        for variant in VARIANTS:
            run_id = uuid.uuid4().hex
            counters = work / variant
            counters.mkdir()
            interventions = ["right"] if variant == "partial" else (
                ["right", "left"] if variant in ("direct", "literal") else ["left", "right"])
            argv = [str(exe), variant, run_id, *interventions]
            res = subprocess.run(argv, cwd=APP, env={**runner.target_env, "GOCOVERDIR": str(counters)},
                                 capture_output=True, timeout=120, check=True)
            raw = res.stdout
            rows = raw.decode("utf-8")
            first = parse(rows.splitlines()[0])
            raw_sha = hashlib.sha256(raw).hexdigest()
            doc = {"version": "1", "run_id": run_id, **identity, "build_id": build_id,
                   "source": first["source"], "fixed_controls_id": first["fixed_controls_id"],
                   **{k: first["design"][k] for k in sorted(DESIGN)},
                   "provenance": {"source": "postsca.local-control-trials/v1", "locator": "sha256:" + raw_sha}}
            validate_doc(doc)
            count = validate_rows(doc, rows)
            observed = [parse(line) for line in rows.splitlines()]
            sent = [hashlib.sha256(value.encode("utf-8")).hexdigest() for value in interventions]
            for name in ("Show", "Log"):
                if [r["value_in"] for r in observed if r["target"]["symbol"] == name] != sent:
                    raise ValueError(f"Recorded source values for {name} differ from the external argv sequence")
            (out / (raw_sha + ".jsonl")).write_bytes(raw)
            path = out / (variant + ".json")
            path.write_text(json.dumps(doc, indent=2) + "\n", encoding="utf-8", newline="\n")
            commands.append({"variant": variant, "argv": argv, "exit_code": res.returncode,
                             "run_id": run_id, "input_sha256_in_argv_order": sent, "raw_sha256": raw_sha, "rows": count,
                             "document_sha256": hashlib.sha256(path.read_bytes()).hexdigest()})
        rejected = [str(exe), "direct", "rejected-domain-control", "left", "off-domain"]
        invalid = subprocess.run(rejected, cwd=APP, env={**runner.target_env, "GOCOVERDIR": str(counters)},
                                 capture_output=True, timeout=120)
        if invalid.returncode == 0 or invalid.stdout or b"outside the fixed trial domain" not in invalid.stderr:
            raise ValueError("The finite trial driver accepted an out-of-domain argument")
    with runner.open_session() as session:
        if identity != session.trace_identity:
            raise ValueError("Trial program changed during recording")
    (out / "recording.json").write_text(json.dumps({"build_id": build_id, "prepare": runner.commands,
                                       "recordings": commands, "domain_rejection": {"argv": rejected,
                                       "exit_code": invalid.returncode, "emitted_observations": 0}}, indent=2) + "\n", encoding="utf-8")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--out", type=Path, required=True)
    parser.add_argument("--go", default=os.environ.get("POSTSCA_GO", "go"))
    args = parser.parse_args()
    record(args.out.resolve(), args.go)
