"""Exercise the original JSON tokens through profile ingestion and both wire endpoints."""
import argparse
from contextlib import chdir
from decimal import Decimal
from hashlib import sha256
import json
from pathlib import Path
import re
import subprocess
import sys
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

from postsca.analysis_protocol import ProtocolError
from postsca.profile_store import ProfileStore
from postsca.wire_protocol import condition_request, read_request, validate_request
from tests.test_wire_parameter_validation import helper
from tests.test_wire_v2 import FIXTURES, GO, ROOT


NUMBERS = ROOT / "tests/fixtures/decision-numbers"
PROFILE = ROOT / "tests/fixtures/conditions-v030/complex-profile.json"
REQUEST = FIXTURES / "authorization.json"
CASES = {"large-integer": True, "distinct-fractions": False, "exponent": True,
         "boolean": False, "string": False}
FINDING = {"cve": "CVE-2099-0001", "ecosystem": "Go", "component_name": "example.org/bindings-control"}
REPORT = None


def case_input(template, case):
    # Substitute JSON text directly. The first numeric parse belongs to the reader under test.
    raw = (NUMBERS / (case + ".json")).read_bytes().strip()
    assert raw.startswith(b"{") and raw.endswith(b"}")
    pattern = rb'"allowed":\s*\[\s*"allow"\s*\],\s*"denied":\s*\[\s*"deny"\s*\]'
    result, count = re.subn(pattern, lambda _: raw[1:-1], template.read_bytes())
    assert count == 1, f"Expected one decision mapping in {template}"
    return result


def load_profile(directory, raw):
    (directory / "profile.json").write_bytes(raw)
    entry = {"cve": FINDING["cve"], "ecosystem": FINDING["ecosystem"],
             "component": FINDING["component_name"], "profile_id": "synthetic:all-condition-forms",
             "revision": 1, "path": "profile.json"}
    (directory / "index.json").write_text(json.dumps({"store_version": 1, "active": [entry]}), encoding="utf-8")
    store = ProfileStore(directory)
    return store, store.match(FINDING)


def record(name, data):
    if REPORT is not None:
        path = REPORT / name
        path.parent.mkdir(parents=True, exist_ok=True)
        if not isinstance(data, bytes):
            data = (json.dumps(data, ensure_ascii=False, indent=2) + "\n").encode("utf-8")
        path.write_bytes(data)


@unittest.skipUnless(GO, "Go is required for decision-number interchange")
class DecisionNumberTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.runner = helper()

    def test_raw_values_in_profile_request_and_native_go(self):
        for case, overlap in CASES.items():
            request = case_input(REQUEST, case)
            profile = case_input(PROFILE, case)
            with TemporaryDirectory() as tmp:
                _, selection = load_profile(Path(tmp), profile)
            try:
                validate_request(read_request(request))
            except ProtocolError as exc:
                message = str(exc)
            else:
                message = None
            command = [str(self.runner.binary), "--check", str(ROOT / "postsca/schemas")]
            proc = subprocess.run(command, cwd=ROOT, env=self.runner.target_env, input=request,
                                  capture_output=True, timeout=60)
            response = json.loads(proc.stdout)
            record(f"{case}/request.json", request)
            record(f"{case}/profile.json", profile)
            record(f"{case}/go-response.json", proc.stdout)
            record(f"{case}/diagnostics.json", {"selection": selection, "python_error": message,
                    "go_command": command, "go_exit_code": proc.returncode})
            field = "/parameters/decision_source/denied/0"
            with self.subTest(case=case, reader="ProfileStore"):
                if overlap:
                    self.assertEqual(selection["status"], "invalid_revision")
                    self.assertIn(("DECISION_OVERLAP", "/scenarios/0/conditions/6" + field),
                                  [(d["code"], d["pointer"]) for d in selection["diagnostics"]])
                else:
                    self.assertEqual(selection["status"], "selected", selection)
            with self.subTest(case=case, reader="Python"):
                if overlap:
                    self.assertIn("/condition" + field, message or "")
                else:
                    self.assertIsNone(message)
            with self.subTest(case=case, reader="Go"):
                expected = ("ERROR", "invalid_request", 2) if overlap else ("UNKNOWN", "unsupported", 0)
                self.assertEqual((response["status"], response["basis"]["code"], proc.returncode), expected)
                if overlap:
                    self.assertIn("/condition" + field, response["basis"]["reason"])

    def test_go_runner_preserves_both_fractional_numbers_on_stdin(self):
        # Interpose a byte tee after GoRunner's text encoding. The real helper reads
        # the exact file saved below, including any whitespace or numeric notation.
        run_process = subprocess.run
        for origin in ("request", "profile"):
            with self.subTest(origin=origin), TemporaryDirectory() as tmp, chdir(ROOT):
                folder = Path(tmp)
                stdin_path = folder / "stdin.json"

                def tee(command, **kwargs):
                    self.assertEqual(command[:2], [str(self.runner.binary), "--check"])
                    return run_process([sys.executable, str(NUMBERS / "stdin_tee.py"), str(stdin_path), *command],
                                       **kwargs)

                try:
                    raw = case_input(REQUEST, "distinct-fractions")
                    if origin == "request":
                        request = read_request(raw)
                    else:
                        store, selection = load_profile(folder, case_input(PROFILE, "distinct-fractions"))
                        document = store.selected_document(selection)
                        self.assertIsNotNone(document, selection)
                        header = json.loads(REQUEST.read_bytes())
                        request = condition_request(document, "all_forms", "authorized",
                                                    request_id=header["request_id"], snapshot_id=header["snapshot_id"],
                                                    project_ref=header["project_ref"])
                    with patch("postsca.go_runner.subprocess.run", side_effect=tee) as invoked:
                        response = self.runner.check_request(request)
                    invoked.assert_called_once()
                except (ProtocolError, AssertionError) as exc:
                    record(f"runner-{origin}/diagnostics.json",
                           {"error": str(exc), "go_stdin_observed": stdin_path.exists()})
                    raise
                received = stdin_path.read_bytes()
                fields = json.loads(received, parse_float=Decimal)["condition"]["parameters"]["decision_source"]
                record(f"runner-{origin}/go-stdin.json", received)
                record(f"runner-{origin}/go-response.json", response)
                record(f"runner-{origin}/diagnostics.json", {"go_stdin_sha256": sha256(received).hexdigest(),
                       "go_stdin_size": len(received), "process": self.runner.commands[-1]})
                self.assertEqual(fields["allowed"], [Decimal("0.3")])
                self.assertEqual(fields["denied"], [Decimal("0.30000000000000001")])
                self.assertIsInstance(fields["allowed"][0], Decimal)
                self.assertIsInstance(fields["denied"][0], Decimal)
                self.assertEqual((response["status"], response["basis"]["code"]), ("UNKNOWN", "unsupported"))


if __name__ == "__main__":
    parser = argparse.ArgumentParser(add_help=False)
    parser.add_argument("--record", type=Path)
    options, rest = parser.parse_known_args()
    REPORT = options.record.resolve() if options.record else None
    unittest.main(argv=[__file__, *rest])
