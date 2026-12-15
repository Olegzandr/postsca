"""Replay offline observations of two native demo applications through the regular CLI."""
import argparse
import hashlib
import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

from postsca.go_runner import GoRunner
from postsca.target_context import build_target_binary, context_identity
from postsca.wire_protocol import project_condition, validate_response
from tests.stage4_cli import write_json
from tests.test_operation_contract import GO, ROOT


FIXTURE = ROOT / "tests/fixtures/stage5-auth"
RECORD = None
CONFIGURATION = "preview-board"
MODULES = {"bool": "example.org/postsca-label-check", "method": "example.org/postsca-preview-board"}


def digest(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def observed_value(identifier, path, value, source, locator):
    return {"id": identifier, "root": "runtime", "path": path, "value": value,
            "provenance": {"origin": "target", "source": source, "locator": locator}}


def run_demo(api, executable, label, output):
    # The independently declared scope always requests the same demo principal/resource/action.
    # Changing the arguments exercises decisions for *other* principals, resources and actions.
    run_id = "demo-" + api + "-" + label
    args = [run_id, "one", "visitor", "board-note", "write", "open", "target"]
    overrides = {"deny": (5, "closed"), "unmapped": (5, "pending"), "other-principal": (2, "editor"),
                 "other-resource": (3, "poster"), "other-action": (4, "view"), "other-call": (6, "other"),
                 "other-instance": (1, "two")}
    if label in overrides:
        slot, value = overrides[label]
        args[slot] = value
    proc = subprocess.run([str(executable), *args], capture_output=True, check=True, timeout=30)
    native = output / (api + "-" + label + ".native.jsonl")
    native.write_bytes(proc.stdout)
    raw = json.loads(proc.stdout)
    module = MODULES[api]
    if raw["file"].replace("\\", "/") != module + "/main.go":
        raise ValueError("recorder did not return the trimpath physical caller in this demo")
    symbol = raw["runtime_symbol"].removeprefix("main.")
    if symbol not in ("CheckLabel", "CheckOther", "(*Board).Review"):
        raise ValueError("recorder returned an unexpected symbol")
    scope = {"run_id": run_id, "instance_id": "one", "roles": {"actor.untrusted": "visitor"},
             "header": {"name": "X-Demo-Label", "credential_resource": "board-note"}}
    event = {"module": module, "package": module, "symbol": symbol, "file": "main.go",
             "source_sha256": digest(FIXTURE / api / "main.go"),
             **{k: raw[k] for k in ("line", "run_id", "instance_id", "arguments", "results")}}
    values = [
        observed_value("scope", ["demo", "header"], scope, "demo operator settings",
                       "expected run, check instance, role and synthetic header resource"),
        observed_value("observed-check", ["authorization", "decision"], event,
                       native.name, "line 1 sha256:" + digest(native)),
    ]
    return values, raw, [str(executable), *args]


@unittest.skipUnless(GO, "The authorization controls require the Go compiler")
class AuthorizationTests(unittest.TestCase):
    def check_app(self, api, labels):
        with tempfile.TemporaryDirectory() as tmp:
            output = RECORD or Path(tmp)
            output.mkdir(parents=True, exist_ok=True)
            app = FIXTURE / api
            runner = GoRunner(app, go=GO)
            identity = context_identity(runner, CONFIGURATION)
            executable = Path(tmp) / "demo.exe"
            self.assertEqual(build_target_binary(runner, executable), identity["build_id"])
            profile = json.loads((FIXTURE / "profiles" / api / "1.json").read_bytes())
            for label, expected in labels.items():
                with self.subTest(api=api, observation=label):
                    values, raw, native_argv = run_demo(api, executable, label, output)
                    context = output / (api + "-" + label + ".context.json")
                    report = output / (api + "-" + label + ".json")
                    write_json(context, {"protocol_version": "2.0.0", **identity, "values": values})
                    argv = [sys.executable, "-m", "postsca", "analyze", "--sca-format", "cyclonedx-json",
                            "--sca", str(FIXTURE / (api + ".cdx.json")), "--profiles", str(FIXTURE / "profiles"),
                            "--project", str(app), "--package", ".", "--go", str(GO), "--context", str(context),
                            "--configuration-id", CONFIGURATION, "--out", str(report)]
                    proc = subprocess.run(argv, cwd=ROOT, capture_output=True, timeout=300)
                    if RECORD:
                        write_json(output / (api + "-" + label + ".commands.json"),
                                   {"recorder": native_argv, "build": identity["build_id"],
                                    "analyze": argv, "exit_code": proc.returncode})
                    self.assertEqual(proc.returncode, 0, proc.stderr or report.read_bytes())
                    a = json.loads(report.read_bytes())["analysis"]
                    self.assertEqual(a["technical_result"]["status"], "COMPLETE")
                    finding, = a["findings"]
                    self.assertEqual(finding["cve_result"]["verdict"], "UNKNOWN")
                    scenario, = finding["scenarios"]
                    rows = {row["condition_id"]: row for row in scenario["condition_results"]}
                    self.assertEqual(rows["present"]["value"], "TRUE")
                    row = rows["decision"]
                    self.assertEqual((row["value"], row["status"]), (expected, expected), row["basis"])
                    self.assertEqual(row["selected_handler"], "authorization.observed_decision")
                    self.assertTrue(row["basis"]["reason"])
                    self.assertNotEqual(rows["present"]["request_id"], row["request_id"])
                    self.assertEqual(a["snapshot_id"], row["snapshot_id"])
                    request = row["request"]
                    external_refs = [{"kind": "context", "snapshot_id": a["snapshot_id"], "sha256": digest(context)}]
                    self.assertEqual(request, project_condition(profile, "access", "decision",
                                     project_ref=request["project_ref"], request_id=row["request_id"],
                                     snapshot_id=a["snapshot_id"], external_refs=external_refs))
                    validate_response({k: row[k] for k in ("protocol_version", "request_id", "snapshot_id",
                                                            "status", "basis")}, request)
                    refs = row["basis"]["observations"]
                    self.assertEqual({ref["pointer"] for ref in refs}, {"/values/0", "/values/1"})
                    self.assertTrue(all(ref["sha256"] == digest(context) for ref in refs))
                    if expected == "UNKNOWN" and label not in ("unmapped",):
                        continue
                    decision = row["basis"]["decision"]
                    self.assertEqual((decision["principal"], decision["resource"], decision["action"]),
                                     ("visitor", "board-note", "write"))
                    self.assertEqual((decision["run_id"], decision["instance_id"]), (raw["run_id"], raw["instance_id"]))
                    self.assertEqual(json.loads(decision["result_json"]), raw["results"][0])
                    mapped = {"TRUE": "allowed", "FALSE": "denied", "UNKNOWN": None}[expected]
                    self.assertEqual(decision.get("mapped"), mapped)
                    evidence = row["basis"]["evidence"][0]
                    self.assertEqual(evidence["line"], raw["line"])
                    self.assertEqual(Path(evidence["file"]), app / "main.go")
                    self.assertEqual(evidence["sha256"], digest(app / "main.go"))
                    line = (app / "main.go").read_bytes().splitlines()[evidence["line"] - 1]
                    self.assertEqual(line[evidence["column"] - 1:evidence["column"]], b"(")

    def test_function_observations_and_scope(self):
        self.check_app("bool", {"allow": "TRUE", "deny": "FALSE", "other-principal": "UNKNOWN",
                                "other-resource": "UNKNOWN", "other-action": "UNKNOWN",
                                "other-call": "UNKNOWN", "other-instance": "UNKNOWN"})

    def test_method_observations_and_mapping(self):
        self.check_app("method", {"allow": "TRUE", "deny": "FALSE", "unmapped": "UNKNOWN"})


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--record", type=Path)
    args, test_args = parser.parse_known_args()
    RECORD = args.record.resolve() if args.record else None
    unittest.main(argv=[sys.argv[0], *test_args])
