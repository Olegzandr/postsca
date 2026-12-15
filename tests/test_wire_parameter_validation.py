"""Run the same valid and edited conditions through all three public validators."""
import json
from pathlib import Path
import subprocess
import sys
import unittest

from postsca.analysis_protocol import ProtocolError
from postsca.go_runner import GoRunner
from postsca.profile_validation import validate_profile
from postsca.wire_protocol import validate_request
from tests.test_wire_v2 import GO, PROJECT, ROOT, fixture


def helper():
    runner = GoRunner(PROJECT, go=GO, cache=ROOT / ".postsca-cache")
    runner.build_helper()
    return runner


def check_wire(runner, request):
    try:
        validate_request(request)
    except ProtocolError as exc:
        python_error = str(exc)
    else:
        python_error = None
    raw = json.dumps(request, ensure_ascii=False, indent=2).encode("utf-8")
    result = subprocess.run([str(runner.binary), "--check", str(ROOT / "postsca/schemas")],
                            input=raw, capture_output=True, cwd=ROOT, env=runner.target_env, timeout=60)
    return raw, python_error, result


def observe(record_dir=None):
    runner = helper()
    cases = json.loads((ROOT / "tests/fixtures/wire-parameter-edits.json").read_bytes())
    for case in cases:
        for edited in (False, True):
            request = fixture(case["form"])
            condition = request["condition"]
            profile = json.loads((ROOT / "tests/fixtures/conditions-v030/complex-profile.json").read_bytes())
            conditions = profile["scenarios"][0]["conditions"]
            index = next(i for i, row in enumerate(conditions) if row["id"] == condition["id"])
            if edited:
                parent = condition["parameters"]
                for field in case["field"][:-1]:
                    parent = parent[field]
                parent[case["field"][-1]] = case["value"]
            conditions[index] = condition
            profile_errors = validate_profile(profile)
            raw, python_error, result = check_wire(runner, request)
            response = json.loads(result.stdout)
            if record_dir:
                directory = record_dir / case["form"] / ("invalid" if edited else "valid")
                directory.mkdir(parents=True, exist_ok=True)
                (directory / "request.json").write_bytes(raw)
                (directory / "go-response.json").write_bytes(result.stdout)
                report = {"python": python_error, "profile": profile_errors, "go_exit": result.returncode,
                          "command": result.args, "cwd": str(ROOT)}
                (directory / "diagnostics.json").write_text(
                    json.dumps(report, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
            yield case, edited, index, profile_errors, python_error, response, result.returncode


@unittest.skipUnless(GO, "Go is required for cross-runtime parameter validation")
class WireParameterValidationTests(unittest.TestCase):
    def test_descriptors_predicates_and_json_scalar_identity(self):
        runner = helper()
        for member in ("related_conditions", "predicate", "decision_source"):
            with self.subTest(member=member):
                if member == "decision_source":
                    request = fixture("authorization")
                    source = request["condition"]["parameters"]["decision_source"]
                    source.update(allowed=[True, 1], denied=[False])
                    _, python, result = check_wire(runner, request)
                    self.assertIsNone(python)
                    self.assertEqual((result.returncode, json.loads(result.stdout)["status"]), (0, "UNKNOWN"))
                    source["denied"].append(1.0)
                    pointer = "/condition/parameters/decision_source/denied/1"
                else:
                    request = fixture("protection")
                    if member == "predicate":
                        request["condition"]["parameters"]["predicate"]["binding"] = "payload"
                        pointer = "/condition/parameters/predicate/binding"
                    else:
                        request["related_conditions"][0]["parameters"]["expected"] = {"literal": True}
                        pointer = "/related_conditions/0/parameters/expected/literal"
                _, python, result = check_wire(runner, request)
                self.assertIn(pointer, python or "")
                basis = json.loads(result.stdout)["basis"]
                self.assertEqual((result.returncode, basis["code"]), (2, "invalid_request"))
                self.assertIn(pointer, basis["reason"])

    def test_ready_requests_and_profile_agree_before_dispatch(self):
        for case, edited, index, errors, python, go, exit_code in observe():
            pointer = case["pointer"]
            with self.subTest(case=case["form"], edited=edited, validator="profile"):
                if edited:
                    self.assertIn((case["error"], f"/scenarios/0/conditions/{index}{pointer}"),
                                  [(e["code"], e["pointer"]) for e in errors])
                else:
                    self.assertEqual(errors, [])
            with self.subTest(case=case["form"], edited=edited, validator="python"):
                if edited:
                    self.assertIn("/condition" + pointer, python or "")
                else:
                    self.assertIsNone(python)
            with self.subTest(case=case["form"], edited=edited, validator="go"):
                observed = (go["status"], go["basis"]["code"], exit_code)
                if edited:
                    self.assertEqual(observed, ("ERROR", "invalid_request", 2))
                    self.assertIn("/condition" + pointer, go["basis"]["reason"])
                else:
                    self.assertEqual(observed, ("UNKNOWN", "unsupported", 0))


if __name__ == "__main__":
    if len(sys.argv) == 3 and sys.argv[1] == "--record":
        list(observe(Path(sys.argv[2])))
    else:
        unittest.main()
