"""Exercise the v2 project directory at the caller/Go subprocess boundary."""
import argparse
from contextlib import chdir
from copy import deepcopy
import hashlib
import json
from pathlib import Path
import unittest
from unittest.mock import patch

from postsca.analysis_protocol import ProtocolError
from postsca.go_runner import GoRunner
from tests.test_operation_contract import GO, ROOT
from tests.test_wire_v2 import FIXTURES, PROJECT, fixture


REPORT_DIR = None


def record(name, observation):
    if REPORT_DIR is not None:
        (REPORT_DIR / name).write_text(json.dumps(observation, ensure_ascii=False, indent=2) + "\n",
                                       encoding="utf-8")


@unittest.skipUnless(GO, "Go is required to exercise the project path in a subprocess")
class ProjectPathExchangeTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.runner = GoRunner(PROJECT, go=GO, cache=ROOT / ".postsca-cache")
        cls.runner.build_helper()

    def test_original_relative_and_absolute_request_identify_the_same_call(self):
        original_bytes = (FIXTURES / "operation.json").read_bytes()
        relative = json.loads(original_bytes)
        absolute = deepcopy(relative)
        absolute["project_ref"]["directory"] = str(PROJECT)
        self.assertFalse(Path(relative["project_ref"]["directory"]).is_absolute())
        observations = {}
        with chdir(ROOT):
            for name, request in (("relative", relative), ("absolute", absolute)):
                with patch.object(self.runner, "run", wraps=self.runner.run) as process:
                    response = self.runner.check_request(request)
                process.assert_called_once()
                transmitted = json.loads(process.call_args.kwargs["input_text"])
                observations[name] = (transmitted, response)
                record(name + ".json", {"request": request, "go_request": transmitted,
                                        "go_response": response, "process": self.runner.commands[-1]})
        self.assertEqual(relative, json.loads(original_bytes), "The caller's request was mutated")
        self.assertEqual((FIXTURES / "operation.json").read_bytes(), original_bytes)
        for name, (transmitted, response) in observations.items():
            with self.subTest(name=name):
                self.assertEqual(response["status"], "TRUE", response["basis"])
                self.assertEqual(response["basis"]["code"], "typed_call_present")
                self.assertEqual(transmitted, absolute)
                proof, = response["basis"]["evidence"]
                source = PROJECT / "main.go"
                self.assertEqual(Path(proof["file"]), source)
                self.assertEqual((proof["line"], proof["column"]), (8, 15))
                self.assertEqual(proof["sha256"], hashlib.sha256(source.read_bytes()).hexdigest())
        self.assertEqual(observations["relative"], observations["absolute"])

    def test_another_real_project_is_rejected_before_calling_go(self):
        request = fixture("operation")
        request["project_ref"]["directory"] = "tests/fixtures/operation"
        before = len(self.runner.commands)
        with chdir(ROOT):
            self.assertTrue((Path(request["project_ref"]["directory"]) / "go.mod").is_file())
            with self.assertRaisesRegex(ProtocolError, "project_ref") as refusal:
                self.runner.check_request(request)
        self.assertEqual(len(self.runner.commands), before)
        record("other-project.json", {"request": request, "diagnostic": str(refusal.exception),
                                      "exception": type(refusal.exception).__name__, "go_process_calls": 0})


if __name__ == "__main__":
    parser = argparse.ArgumentParser(add_help=False)
    parser.add_argument("--record", type=Path)
    args, other = parser.parse_known_args()
    if args.record:
        REPORT_DIR = args.record.resolve()
        REPORT_DIR.mkdir(parents=True)
    unittest.main(argv=[__file__, *other])
