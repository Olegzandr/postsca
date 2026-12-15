"""Real CLI acceptance and native ordinary-request checks for http-path/1."""
import argparse
import copy
import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

from postsca.analysis_protocol import ProtocolError
from postsca.wire_protocol import validate_response
from tests.test_operation_contract import GO, ROOT
from tests.test_prepare import resolve_pointer

RECORD = None
FIXTURE = ROOT / "tests/fixtures/http-argument"


def sha(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


@unittest.skipUnless(GO, "Requires the pinned Go toolchain and local modules")
class HTTPArgumentTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.temporary = tempfile.TemporaryDirectory()
        cls.output = RECORD or Path(cls.temporary.name)
        cls.output.mkdir(parents=True, exist_ok=True)
        cls.runs = {}

    @classmethod
    def tearDownClass(cls):
        cls.temporary.cleanup()

    def analyze(self, api, index):
        key = api, index
        if key in self.runs:
            return self.runs[key]
        dest = self.output / f"{api}-{index}"
        dest.mkdir()
        store = FIXTURE / f"profiles-{api}-{index}"
        app = FIXTURE / "app"
        source_before = {p: p.read_bytes() for p in app.glob("*") if p.is_file()}
        profile_path = store / "fixture/1.json"
        profile_before = profile_path.read_bytes()
        command = [sys.executable, "-m", "postsca", "analyze", "--analysis-mode", "registry",
                   "--sca-format", "cyclonedx-json", "--sca", str(FIXTURE / "input.cdx.json"),
                   "--profiles", str(store), "--project", str(app), "--go", str(GO),
                   "--out", str(dest / "analysis.json")]
        if api == "pad":
            command += ["--tags", "pad"]
        if cache := os.environ.get("POSTSCA_TEST_LOCAL_CACHE"):
            command += ["--cache", cache]
        run = subprocess.run(command, cwd=ROOT, capture_output=True, timeout=300)
        (dest / "stdout.log").write_bytes(run.stdout)
        (dest / "stderr.log").write_bytes(run.stderr)
        (dest / "command.json").write_text(json.dumps({"command": command, "exit_code": run.returncode}, indent=2) + "\n")
        self.assertEqual(run.returncode, 0, run.stderr)
        report = json.loads((dest / "analysis.json").read_bytes())
        analysis = report["analysis"]
        finding, = analysis["findings"]
        self.assertEqual(finding["profile"]["status"], "selected", finding["profile"])
        self.assertEqual(finding["profile"]["sha256"], hashlib.sha256(profile_before).hexdigest())
        self.assertEqual(profile_path.read_bytes(), profile_before)
        self.assertEqual({p: p.read_bytes() for p in app.glob("*") if p.is_file()}, source_before)
        self.assertEqual(finding["cve_result"]["verdict"], "UNKNOWN")
        self.assertEqual(analysis["technical_result"]["status"], "COMPLETE")
        scenario, = finding["scenarios"]
        checks = {r["condition_id"]: r for r in scenario["condition_results"]}
        self.assertEqual(checks["reachable"]["value"], "TRUE", checks["reachable"]["basis"])
        control = checks["controlled"]
        self.assertEqual(control["selected_handler"], "data_control.http_argument")
        self.assertEqual(control["value"], "TRUE" if index == 0 else "FALSE", control["basis"])
        expected_symbol = "Label" if api == "label" else "(Pad).Stamp"
        ids = []
        for row in checks.values():
            request = row["request"]
            self.assertEqual(row["request_id"], request["request_id"])
            self.assertEqual(row["snapshot_id"], analysis["snapshot_id"])
            self.assertEqual(next(b["selector"]["names"] for b in request["bindings"] if b["id"] == "target"), [expected_symbol])
            response = {key: row[key] for key in ("protocol_version", "request_id", "snapshot_id", "status", "basis")}
            validate_response(response, request)
            proof = row["basis"]["http_path"]
            ids.append(proof["path_id"])
            self.assertEqual((proof["model"], proof["scope"]), ("http-admitted-body/1", "admitted_request"))
            for point in row["basis"]["evidence"]:
                path = Path(point["file"])
                self.assertEqual(sha(path), point["sha256"])
                line = path.read_bytes().splitlines()[point["line"] - 1]
                self.assertIn(point["column"], range(1, len(line) + 2))
        self.assertEqual(len(set(ids)), 1, "Reachability and control refer to different invocation contexts")
        self.assertEqual(control["basis"]["http_path"]["argument_index"], index)
        candidates = scenario["candidates"]
        original, = [candidate for candidate in candidates if "http_path_id" in candidate]
        self.assertEqual(original["http_path_id"], ids[0])
        self.assertEqual(original["joint_feasibility"], "UNKNOWN")
        joint_candidates = [candidate for candidate in candidates if "joint_request_id" in candidate]
        if index == 0:
            joint_candidate, = joint_candidates
            check, = scenario["joint_checks"]
            self.assertEqual(joint_candidate["joint_request_id"], check["request"]["request_id"])
            self.assertEqual(joint_candidate["case_refs"], check["request"]["cases"])
            self.assertEqual(joint_candidate["joint_feasibility"], "TRUE")
            self.assertEqual(check["response"]["status"], "TRUE")
            validate_response(check["response"], check["request"])
            self.assertEqual({fact["request_id"] for fact in joint_candidate["facts"].values()},
                             {row["request_id"] for row in checks.values()})
        else:
            self.assertEqual(joint_candidates, [])
            self.assertFalse(scenario.get("joint_checks"))
        for fact in scenario["fact_ledger"]["facts"]:
            resolve_pointer(report, fact["proof_ref"])
            self.assertEqual(fact["scope"]["http_path"]["path_id"], ids[0])
        session, = [c for c in analysis["commands"] if "--session" in c["command"]]
        loads = [e for e in session["events"] if e["event"] == "project_load"]
        self.assertEqual(len(loads), 1)
        self.assertEqual(loads[0]["project_loads"], 1)
        self.runs[key] = report, checks
        return report, checks

    def test_profile_selects_two_apis_and_the_actual_argument(self):
        api_ids = []
        for api in ("label", "pad"):
            path_ids = []
            for index in (0, 1):
                with self.subTest(api=api, index=index):
                    _, checks = self.analyze(api, index)
                    path_ids.append(checks["controlled"]["basis"]["http_path"]["path_id"])
            self.assertEqual(path_ids[0], path_ids[1])
            api_ids.append(path_ids[0])
        self.assertNotEqual(api_ids[0], api_ids[1], "Different callback values at the same wrapper site were mixed")

    def test_native_ordinary_requests_on_both_apis(self):
        for api in ("label", "pad"):
            with self.subTest(api=api):
                command = [str(GO), "test", "-count=1", "-v"]
                if api == "pad":
                    command += ["-tags", "pad"]
                run = subprocess.run(command, cwd=FIXTURE / "app", capture_output=True, timeout=180)
                (self.output / f"native-{api}.log").write_bytes(run.stdout + run.stderr)
                self.assertEqual(run.returncode, 0, run.stderr)
                self.assertIn(b"PASS", run.stdout)
                self.assertIn(b"body=ff0080 first=ff0080", run.stdout)

    def test_forged_http_proof_is_rejected(self):
        _, checks = self.analyze("label", 0)
        row = checks["controlled"]
        original = {key: row[key] for key in ("protocol_version", "request_id", "snapshot_id", "status", "basis")}
        edits = [
            lambda r: r["basis"]["http_path"].update(argument_index=1),
            lambda r: r["basis"]["http_path"].update(target_evidence=99999),
            lambda r: r["basis"]["http_path"].update(chain_evidence=[1]),
            lambda r: r.update(status="FALSE"),
            lambda r: r["basis"]["http_path"].update(model="unverified-model"),
            lambda r: r.update(snapshot_id="another-snapshot"),
            lambda r: r["basis"].pop("http_path"),
            lambda r: r["basis"]["http_path"].update(scope="test_request"),
        ]
        for edit in edits:
            with self.subTest(edit=edit):
                response = copy.deepcopy(original)
                edit(response)
                with self.assertRaises(ProtocolError):
                    validate_response(response, row["request"])


if __name__ == "__main__":
    parser = argparse.ArgumentParser(add_help=False)
    parser.add_argument("--record", type=Path)
    args, rest = parser.parse_known_args()
    RECORD = args.record.resolve() if args.record else None
    unittest.main(argv=[sys.argv[0], *rest])
