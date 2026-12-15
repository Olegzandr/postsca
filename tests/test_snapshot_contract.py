"""Validate real mutation-control responses against the Python/Go contract."""
import hashlib
import json
from pathlib import Path
import tempfile
import unittest

from postsca.analysis_protocol import validate_request, validate_response
from postsca.go_runner import GoRunner, HELPER
from tests.test_operation_contract import GO, PROJECT, ROOT


@unittest.skipUnless(GO, "Go >=1.26 is required for snapshot integration controls")
class SnapshotContractTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.directory = tempfile.TemporaryDirectory(prefix=".snapshot-test-", dir=ROOT)
        cls.addClassCleanup(cls.directory.cleanup)
        cls.output = Path(cls.directory.name) / "controls"
        runner = GoRunner(PROJECT, go=GO, cache=ROOT / ".postsca-cache")
        raw = runner.run([runner.go, "run", "-buildvcs=false", "./cmd/snapshot-review",
                          "--out", str(cls.output)], HELPER)
        cls.journal = json.loads(raw)
        if cls.journal != json.loads((cls.output / "runs.json").read_bytes()):
            raise AssertionError("Command output differs from its saved journal")
        if cls.journal["status"] != "passed":
            raise AssertionError(cls.journal)
        cls.cases = {case["name"]: case for case in cls.journal["cases"]}

    def response(self, name, *, fresh=False):
        folder = self.output / name
        prefix = "fresh-" if fresh else ""
        request = json.loads((folder / (prefix + "request.json")).read_bytes())
        response = json.loads((folder / (prefix + "response.json")).read_bytes())
        validate_request(request)
        validate_response(response, request)
        source = (folder / ("after" if fresh else "before") / "main.go").read_bytes()
        for evidence in response["basis"]["evidence"]:
            self.assertEqual(evidence["sha256"], hashlib.sha256(source).hexdigest())
            self.assertEqual(Path(evidence["file"]).resolve(), (folder / "project/main.go").resolve())
            self.assertGreaterEqual(evidence["line"], 1)
            self.assertLessEqual(evidence["line"], len(source.splitlines()))
        return response

    def test_added_and_removed_calls_keep_the_loaded_snapshot(self):
        for name, saved, fresh in (("add_call", "FALSE", "TRUE"), ("remove_call", "TRUE", "FALSE")):
            with self.subTest(name=name):
                case = self.cases[name]
                self.assertNotEqual(case["original_sha256"], case["changed_sha256"])
                self.assertEqual(self.response(name)["status"], saved)
                self.assertEqual(self.response(name, fresh=True)["status"], fresh)
                for field, digest in (("original_source", "original_sha256"), ("changed_source", "changed_sha256")):
                    self.assertEqual(hashlib.sha256((self.output / case[field]).read_bytes()).hexdigest(), case[digest])

    def test_unchanged_file_has_consistent_coordinates_and_hash(self):
        case = self.cases["unchanged"]
        self.assertEqual(case["original_sha256"], case["changed_sha256"])
        self.assertEqual(self.response("unchanged")["status"], "TRUE")
        self.assertEqual(self.response("unchanged", fresh=True)["status"], "TRUE")

    def test_line_directive_uses_physical_snapshot_coordinates(self):
        response = self.response("line_directive")
        self.assertEqual(response["status"], "TRUE")
        for evidence in response["basis"]["evidence"]:
            self.assertEqual(Path(evidence["file"]).name, "main.go")
            self.assertEqual(evidence["line"], 7)
            source = (self.output / "line_directive/before/main.go").read_bytes()
            self.assertEqual(source.splitlines()[evidence["line"] - 1].strip(), b"First()")

    def test_same_session_and_request_reproduce_exact_response_bytes(self):
        for name, case in self.cases.items():
            with self.subTest(name=name):
                original = (self.output / name / "response.json").read_bytes()
                repeated = (self.output / name / "repeat-response.json").read_bytes()
                self.assertEqual(original, repeated)
                self.assertTrue(case["repeat_byte_identical"])
                self.assertEqual(hashlib.sha256(original).hexdigest(), case["response_sha256"])
                self.assertEqual(case["response_sha256"], case["repeat_response_sha256"])


if __name__ == "__main__":
    unittest.main()
