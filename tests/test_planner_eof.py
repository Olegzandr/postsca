"""Run the normal analyze CLI with a real Go helper cut off after First."""
import argparse
from hashlib import sha256
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import unittest

from tests.test_operation_contract import GO, PROJECT, ROOT


FIXTURE = ROOT / "tests/fixtures/planner-eof"
CONTROL = ROOT / "tests/fixtures/snapshot-planner"
RECORD = None
BASELINE = False


def save(path, document):
    path.write_text(json.dumps(document, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")


def mixed_store(folder):
    """Use the exact accepted revision for YAML and the synthetic modern revision."""
    shutil.copytree(CONTROL / "profiles", folder)
    index = json.loads((folder / "index.json").read_bytes())
    original = json.loads((ROOT / "tests/fixtures/registry/index.json").read_bytes())
    entry, = [r for r in original["active"] if r.get("cve") == "CVE-2019-11254"]
    target = folder / entry["path"]
    target.parent.mkdir()
    shutil.copyfile(ROOT / "tests/fixtures/registry" / entry["path"], target)
    index["active"].insert(0, entry)
    save(folder / "index.json", index)
    return folder


def invoke_cutoff(project, store, sca, dest, *, change_manifest=False, record=False, close_after=None):
    """Run the actual analyze CLI with the existing two-request EOF proxy."""
    output = dest / "analyzed.json"
    journal = dest / "cutoff.jsonl"
    argv = [sys.executable, "-m", "postsca", "analyze", "--sca-format", "cyclonedx-json",
            "--sca", str(sca), "--profiles", str(store), "--project", str(project),
            "--package", ".", "--go", str(GO), "--out", str(output)]
    env = {**os.environ, "PYTHONPATH": str(FIXTURE / "hook"),
           "POSTSCA_TEST_EOF_JOURNAL": str(journal)}
    env.pop("POSTSCA_TEST_EDIT_GO_MOD", None)
    env.pop("POSTSCA_TEST_CLOSE_AFTER", None)
    if change_manifest:
        env["POSTSCA_TEST_EDIT_GO_MOD"] = str(project / "go.mod")
    if close_after is not None:
        env["POSTSCA_TEST_CLOSE_AFTER"] = close_after
    proc = subprocess.run(argv, cwd=ROOT, env=env, capture_output=True, timeout=240)
    report = json.loads(output.read_bytes())
    if record:
        save(dest / "run.json", {"cwd": str(ROOT), "argv": argv, "exit_code": proc.returncode,
                                 "environment": {k: v for k, v in env.items()
                                                 if k in ("PYTHONPATH", "POSTSCA_TEST_EOF_JOURNAL",
                                                          "POSTSCA_TEST_EDIT_GO_MOD", "POSTSCA_TEST_CLOSE_AFTER")},
                                 "stderr": proc.stderr.decode("utf-8", errors="replace")})
    events = [json.loads(line) for line in journal.read_bytes().splitlines()]
    return proc, report, events


@unittest.skipUnless(GO, "These EOF controls require Go")
class PlannerEOFTests(unittest.TestCase):
    def run_cutoff(self, name, *, mixed=False, change_manifest=False):
        work = tempfile.TemporaryDirectory(prefix="planner-eof-")
        self.addCleanup(work.cleanup)
        dest = Path(work.name) if RECORD is None else RECORD / name
        dest.mkdir(parents=True, exist_ok=True)
        if mixed:
            project = dest / "app"
            shutil.copytree(FIXTURE / "app", project)
            store = mixed_store(dest / "profiles")
            sca = FIXTURE / "two-findings.cdx.json"
        else:
            project, store, sca = PROJECT, CONTROL / "profiles", CONTROL / "input.cdx.json"
        proc, report, events = invoke_cutoff(project, store, sca, dest, change_manifest=change_manifest,
                                            record=RECORD is not None)
        self.assertEqual(proc.returncode, 2, proc.stderr)
        self.assertEqual([e["event"] for e in events], ["helper_started", "forwarded", "forwarded",
                                                        "helper_closed_before_response"])
        observed, cutoff = events[2]["response"], events[3]
        analysis = report["analysis"]
        self.assertEqual(observed["status"], "TRUE")
        self.assertEqual(cutoff["exit_code"], 0)
        self.assertEqual(cutoff["manifest_edited"], change_manifest)
        self.assertNotEqual(observed["request_id"], cutoff["request_id"])
        self.assertEqual(observed["snapshot_id"], cutoff["snapshot_id"])
        self.assertEqual(analysis["snapshot_id"], cutoff["snapshot_id"])
        call, = observed["basis"]["evidence"]
        self.assertEqual(Path(call["file"]), project / "main.go")
        raw = (project / "main.go").read_bytes()
        self.assertEqual(call["sha256"], sha256(raw).hexdigest())
        line = raw.splitlines()[call["line"] - 1]
        self.assertTrue(line[:call["column"] - 1].endswith(b"First"))
        self.assertEqual(line[call["column"] - 1:call["column"]], b"(")
        self.assertEqual(analysis["technical_result"]["status"], "ERROR")
        self.assertIn("stdout", json.dumps(analysis["technical_result"]["diagnostics"]))
        newer = analysis["findings"][-1]
        self.assertEqual(newer["profile"]["profile_id"], "synthetic:two-operation-presence")
        self.assertEqual(newer["cve_result"]["verdict"], "UNKNOWN")
        if BASELINE:
            self.assertEqual(newer["scenarios"], [])
        else:
            scenario, = newer["scenarios"]
            first, unfinished = scenario["condition_results"]
            self.assertEqual(first["condition_id"], "first_present")
            self.assertEqual(first["completion"], "completed")
            for key, value in observed.items():
                self.assertEqual(first[key], value)
            self.assertEqual(unfinished["condition_id"], "second_present")
            self.assertEqual(unfinished["status"], "UNKNOWN")
            self.assertEqual(unfinished["value"], "UNKNOWN")
            self.assertEqual(unfinished["completion"], "interrupted")
            self.assertEqual(unfinished["request_id"], cutoff["request_id"])
            self.assertEqual(unfinished["snapshot_id"], cutoff["snapshot_id"])
            self.assertEqual(unfinished["basis"]["code"], "check_interrupted")
            self.assertIn("stdout", unfinished["basis"]["reason"])
            self.assertEqual(unfinished["basis"]["evidence"], [])
        if mixed:
            old, second = analysis["findings"]
            self.assertIs(second, newer)
            self.assertEqual(old["profile"]["revision"], 2)
            selected = old["applicability"]["selected_module"]
            self.assertEqual((selected["Path"], selected["Version"]), ("gopkg.in/yaml.v2", "v2.2.8"))
            sums = (project / "go.sum").read_text().splitlines()
            self.assertIn(f"gopkg.in/yaml.v2 v2.2.8 {selected['Sum']}", sums)
            self.assertIn(f"gopkg.in/yaml.v2 v2.2.8/go.mod {selected['GoModSum']}", sums)
            decision = old["cve_result"]
            if BASELINE or change_manifest:
                self.assertEqual(decision["verdict"], "UNKNOWN")
                if change_manifest and not BASELINE:
                    self.assertEqual(old["applicability"]["value"], "UNKNOWN")
                    self.assertNotEqual(decision.get("version_applicability"), "FALSE")
                    failures = analysis["technical_result"]["diagnostics"]
                    self.assertTrue(any(failure["code"] == "build_integrity_failed" and "go.mod" in str(failure)
                                        for failure in failures), failures)
            else:
                self.assertEqual((decision["verdict"], decision["reason_code"]), ("EXCLUDED", "version_not_affected"))
                self.assertEqual(old["applicability"]["value"], "FALSE")
                self.assertEqual(analysis["module_integrity"], "all modules verified")
            for item in analysis["input_files"]:
                unchanged = sha256(Path(item["path"]).read_bytes()).hexdigest() == item["sha256"]
                self.assertEqual(unchanged, not (change_manifest and Path(item["path"]).name == "go.mod"))

    def test_single_keeps_first_correlated_go_response(self):
        self.run_cutoff("single")

    def test_mixed_keeps_verified_fixed_version(self):
        self.run_cutoff("mixed", mixed=True)

    def test_shared_manifest_change_withdraws_fixed_version(self):
        self.run_cutoff("changed-manifest", mixed=True, change_manifest=True)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(add_help=False)
    parser.add_argument("--record", type=Path)
    parser.add_argument("--baseline", action="store_true", help="assert the two defects of the accepted previous version")
    options, other = parser.parse_known_args()
    RECORD = options.record.resolve() if options.record else None
    BASELINE = options.baseline
    unittest.main(argv=[__file__, *other])
