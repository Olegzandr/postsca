"""CLI controls for independent optional observations and build integrity."""
import argparse
import hashlib
import json
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import unittest

from tests.test_operation_contract import GO, ROOT


FIXTURES = ROOT / "tests/fixtures"
CONTROL = FIXTURES / "stage3-control"
TRACE = FIXTURES / "executed-trace/field.json"
RECORD = None


def write(path, document):
    path.write_text(json.dumps(document, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")


@unittest.skipUnless(GO, "A real Go snapshot is required")
class ExternalObservationTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        tmp = tempfile.TemporaryDirectory()
        cls.addClassCleanup(tmp.cleanup)
        output = (RECORD or Path(tmp.name)) / "current-build-trials"
        cmd = [sys.executable, "scripts/record-control-experiment.py", "--go", str(GO), "--out", str(output)]
        subprocess.run(cmd, cwd=ROOT, capture_output=True, check=True, timeout=240)
        cls.current_trials = output / "direct.json"

    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.work = (RECORD or Path(temporary.name)) / self._testMethodName
        self.work.mkdir(parents=True, exist_ok=True)
        self.store = self.work / "profiles"
        shutil.copytree(CONTROL / "profiles", self.store, dirs_exist_ok=True)
        path = self.store / "flow/1.json"
        profile = json.loads(path.read_bytes())
        for scenario in profile["scenarios"]:
            for state in ("present", "executed"):
                scenario["conditions"].append({"id": state, "kind": "operation",
                    "support": scenario["conditions"][0]["support"],
                    "parameters": {"subject": "target", "state": state}})
                scenario["logic"]["all"].append({"condition": state})
        write(path, profile)

    def analyze(self, *extra, fixed=False, project=None, valid=False):
        project, store, sca = project or CONTROL / "app", self.store, CONTROL / "input.cdx.json"
        if fixed:
            project, store, sca = FIXTURES / "yaml/fixed", ROOT / "tests/fixtures/registry", ROOT / "tests/fixtures/sca-evidence/trivy-yaml-http.cdx.json"
        out = self.work / "analysis.json"
        argv = [sys.executable, "-m", "postsca", "analyze", "--project", str(project), "--package", ".",
                "--sca-format", "cyclonedx-json", "--sca", str(sca), "--profiles", str(store),
                "--go", str(GO), "--out", str(out), *map(str, extra)]
        run = subprocess.run(argv, cwd=ROOT, capture_output=True, timeout=180)
        if RECORD:
            write(self.work / "command.json", {"argv": argv, "exit_code": run.returncode})
        self.assertEqual(run.returncode, 0 if valid else 2, run.stderr)
        analysis = json.loads(out.read_bytes())["analysis"]
        self.assertEqual(analysis["technical_result"]["status"], "COMPLETE" if valid else "ERROR")
        self.assertTrue(analysis["module_integrity"])
        self.assertTrue(analysis["loaded_modules"])
        self.assertTrue(all(e["code"] == "external_observation_invalid" for e in analysis["technical_result"]["diagnostics"]))
        if not fixed:
            session, = [cmd for cmd in analysis["commands"] if "--session" in cmd["command"]]
            self.assertEqual(session["exit_code"], 0)
            self.assertEqual(sum(e["event"] == "project_load" for e in session["events"]), 1)
            replies = {e["request_id"]: e for e in session["events"] if e["event"] == "check"}
            for row in self.rows(analysis):
                self.assertEqual((replies[row["request_id"]]["status"], row["snapshot_id"]),
                                 (row["status"], analysis["snapshot_id"]))
                self.assertEqual(replies[row["request_id"]]["snapshot_id"], row["snapshot_id"])
                if "request" in row:
                    self.assertEqual(row["request"]["request_id"], row["request_id"])
                    self.assertEqual(row["request"]["snapshot_id"], row["snapshot_id"])
                if row["condition_id"] == "present":
                    self.assertEqual(row["value"], "TRUE")
                    for ev in row["basis"]["evidence"]:
                        data = Path(ev["file"]).read_bytes()
                        self.assertEqual(hashlib.sha256(data).hexdigest(), ev["sha256"])
                        self.assertEqual(data.splitlines()[ev["line"] - 1][ev["column"] - 1:ev["column"]], b"(")
        return analysis

    @staticmethod
    def rows(analysis):
        return [r for f in analysis["findings"] for s in f["scenarios"] for r in s["condition_results"]]

    def bad_trace(self, *, valid_digest):
        doc = json.loads(TRACE.read_bytes())
        digest = doc["provenance"]["locator"][7:]
        data = b"mode: set\nexample.org/block.go:1.1,2.1 1 2\n"
        if valid_digest:
            digest = hashlib.sha256(data).hexdigest()
            doc["provenance"]["locator"] = "sha256:" + digest
        sidecar = self.work / (digest + ".cover")
        sidecar.write_bytes(data)
        path = self.work / "trace.json"
        write(path, doc)
        return path, sidecar

    def missing_trials(self):
        path = self.work / "trials.json"
        shutil.copyfile(CONTROL / "recordings/direct.json", path)
        return path, self.work / (json.loads(path.read_bytes())["provenance"]["locator"][7:] + ".jsonl")

    def assert_rejected(self, analysis, kind, sidecar, ids):
        error = analysis[kind]["diagnostic"]
        self.assertEqual(analysis[kind]["status"], "invalid")
        self.assertIn(error, analysis["technical_result"]["diagnostics"])
        self.assertEqual((error["input"], error["path"]), (kind, sidecar.as_posix()))
        self.assertIn(sidecar.name, error["message"])
        rows = [r for r in self.rows(analysis) if r["condition_id"] in ids]
        self.assertEqual(len(rows), 2 * len(ids))
        for row in rows:
            self.assertEqual((row["value"], row["status"], row["completion"]), ("UNKNOWN", "UNKNOWN", "completed"))
            self.assertIn(error, row["diagnostics"])
            self.assertEqual(row["effective_basis"]["path"], sidecar.as_posix())
            self.assertNotIn("external_refs", row["request"])

    def test_damaged_trace_preserves_recorded_trials_and_static_calls(self):
        # The content hash is valid. Go's independent set-counter parser detects the invalid value.
        path, bad = self.bad_trace(valid_digest=True)
        analysis = self.analyze("--trace", path, "--control-experiment", self.current_trials)
        self.assert_rejected(analysis, "trace", bad, {"executed"})
        self.assertIn("0 or 1", analysis["trace"]["diagnostic"]["message"])
        for row in self.rows(analysis):
            if row["condition_id"] in ("influence", "choose"):
                self.assertEqual(row["value"], "TRUE")
                self.assertEqual(row["request"]["external_refs"][0]["sha256"], analysis["control_experiment"]["sha256"])

    def test_trials_recorded_for_a_different_build_remain_unknown(self):
        project = self.work / "other-build"
        shutil.copytree(CONTROL / "app", project, dirs_exist_ok=True)
        (project / "build_variant.go").write_text('package main\nfunc init() { println("another build") }\n', encoding="utf-8")
        analysis = self.analyze("--control-experiment", self.current_trials, project=project, valid=True)
        info = analysis["control_experiment"]
        self.assertNotEqual(info["build_id"], info["expected_build_id"])
        controls = [r for r in self.rows(analysis) if r["condition_id"] in ("influence", "choose")]
        self.assertEqual(len(controls), 4)
        for row in controls:
            self.assertEqual(row["value"], "UNKNOWN")
            self.assertIn("executable", row["basis"]["reason"])

    def test_missing_experiment_rejects_only_dependent_conditions(self):
        path, bad = self.missing_trials()
        analysis = self.analyze("--control-experiment", path)
        self.assert_rejected(analysis, "control_experiment", bad, {"influence", "choose"})
        self.assertEqual(len(analysis["technical_result"]["diagnostics"]), 1)

    def test_two_failed_optional_inputs_preserve_fixed_version(self):
        trace, bad_trace = self.bad_trace(valid_digest=False)
        trials, bad_trials = self.missing_trials()
        analysis = self.analyze("--trace", trace, "--control-experiment", trials, fixed=True)
        self.assertEqual({e["path"] for e in analysis["technical_result"]["diagnostics"]},
                         {bad_trace.as_posix(), bad_trials.as_posix()})
        finding, = [f for f in analysis["findings"] if f["profile"]["status"] == "selected"]
        self.assertEqual(finding["applicability"]["selected_module"]["Version"], "v2.2.8")
        self.assertEqual(finding["cve_result"]["verdict"], "EXCLUDED")
        self.assertEqual(finding["cve_result"]["reason_code"], "version_not_affected")

    def test_wrong_json_field_types_are_document_errors(self):
        trace, trials = self.work / "trace.json", self.work / "trials.json"
        write(trace, {**json.loads(TRACE.read_bytes()), "run_id": {"unexpected": 3}})
        write(trials, {**json.loads((CONTROL / "recordings/direct.json").read_bytes()), "source_domain": [True, {}]})
        analysis = self.analyze("--trace", trace, "--control-experiment", trials)
        self.assert_rejected(analysis, "trace", trace, {"executed"})
        self.assert_rejected(analysis, "control_experiment", trials, {"influence", "choose"})


if __name__ == "__main__":
    parser = argparse.ArgumentParser(add_help=False)
    parser.add_argument("--record", type=Path)
    options, extra = parser.parse_known_args()
    RECORD = options.record.resolve() if options.record else None
    unittest.main(argv=[__file__, *extra])
