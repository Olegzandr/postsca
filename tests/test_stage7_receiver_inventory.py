"""Detect the configuration of the actual bluemonday receiver using the shared snapshot."""
import argparse
from copy import deepcopy
import hashlib
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import unittest

from postsca.analysis_protocol import ProtocolError
from postsca.wire_protocol import validate_response
from tests.test_operation_contract import GO, ROOT


STORE = ROOT / "tests/fixtures/stage7-blue-inventory/profiles"
APPS = ROOT / "tests/fixtures/bluemonday"
RECORD = None
PROFILE = Path("CVE-2021-42576/2.json")


def write(path, value):
    path.write_text(json.dumps(value, ensure_ascii=False, indent=2) + "\n", encoding="utf-8", newline="\n")


@unittest.skipUnless(GO, "Requires the Go helper and the local reviewed bluemonday module")
class ReceiverInventoryTests(unittest.TestCase):
    def test_a_permissive_alternate_reader_prevents_exclusion(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            app = root / "app"
            store = root / "profiles"
            shutil.copytree(APPS / "minus", app)
            shutil.copytree(STORE, store)
            (app / "main.go").write_text("""package main
import b "github.com/microcosm-cc/bluemonday"
func main() {
    narrow := b.UGCPolicy()
    _ = narrow.Sanitize("first")
    other := b.UGCPolicy()
    other.AllowElements("select", "option", "style")
    _ = other.SanitizeBytes([]byte("second"))
}
""", encoding="utf-8")
            profile = json.loads((store / PROFILE).read_bytes())
            template, = profile["scenarios"]
            profile["scenarios"] = []
            for method in ("Sanitize", "SanitizeBytes", "SanitizeReader", "SanitizeReaderToWriter"):
                scenario = deepcopy(template)
                scenario["id"] = method.lower()
                operation = next(b for b in scenario["bindings"] if b["kind"] == "operation")
                operation["selector"]["names"] = [f"(*Policy).{method}"]
                support = scenario["conditions"][0]["support"]
                scenario["conditions"].append({"id": "called", "kind": "operation", "support": support,
                                               "parameters": {"subject": operation["id"], "state": "present"}})
                scenario["logic"] = {"all": [{"condition": "called"}, {"condition": "elements"}]}
                profile["scenarios"].append(scenario)
            write(store / PROFILE, profile)
            path = root / "analysis.json"
            command = [sys.executable, "-m", "postsca", "analyze", "--sca-format", "cyclonedx-json",
                       "--sca", "tests/fixtures/sca-evidence/bluemonday-test.cdx.json", "--profiles", str(store),
                       "--project", str(app), "--go", str(GO), "--out", str(path)]
            if cache := os.environ.get("POSTSCA_TEST_LOCAL_CACHE"):
                command += ["--cache", cache]
            done = subprocess.run(command, cwd=ROOT, capture_output=True, timeout=240)
            self.assertEqual(done.returncode, 0, done.stderr)
            finding, = json.loads(path.read_bytes())["analysis"]["findings"]
            self.assertNotEqual(finding["cve_result"]["verdict"], "EXCLUDED")
            for scenario in finding["scenarios"]:
                method = scenario["scenario_id"]
                rows = {r["condition_id"]: r for r in scenario["condition_results"]}
                if method in ("sanitize", "sanitizebytes"):
                    self.assertEqual(rows["elements"]["value"], "TRUE" if method == "sanitizebytes" else "FALSE")
                    receiver, = rows["elements"]["basis"]["call_coverage"]["receiver_sites"]
                    self.assertEqual(receiver["receiver_binding"], "other" if method == "sanitizebytes" else "narrow")
                else:
                    self.assertEqual(rows["called"]["basis"]["code"], "typed_call_absent")
                    self.assertTrue(rows["called"]["basis"]["call_coverage"]["calls_complete"])
                self.assertEqual(scenario["verdict"] == "EXCLUDED", method != "sanitizebytes",
                                 (method, scenario["reason"], scenario["invariant_evaluation"]))

    def test_inventory_in_the_open_session(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = RECORD or Path(tmp)
            root.mkdir(parents=True, exist_ok=True)
            for label, expected in (("plus", "TRUE"), ("minus", "FALSE"), ("other-object", "FALSE"),
                                    ("conditional", "FALSE"), ("same-reader-conflict", "UNKNOWN"),
                                    ("changed-profile", "TRUE"), ("negated", "TRUE")):
                with self.subTest(label=label):
                    folder = root / label
                    folder.mkdir(exist_ok=True)
                    app = APPS / ("minus" if label in {"minus", "changed-profile", "negated"} else "plus")
                    store = STORE
                    if label in {"other-object", "conditional"}:
                        app = folder / "app"
                        shutil.copytree(APPS / "plus", app, dirs_exist_ok=True)
                        path = app / "main.go"
                        source = path.read_text(encoding="utf-8")
                        init = 'p.AllowElements("select", "option", "style")'
                        self.assertEqual(source.count(init), 1)
                        change = ('q := bluemonday.UGCPolicy()\n\tq.AllowElements("select", "option", "style")'
                                  if label == "other-object" else 'if p != nil { ' + init + ' }')
                        path.write_text(source.replace(init, change), encoding="utf-8", newline="\n")
                    elif label == "same-reader-conflict":
                        app = folder / "app"
                        shutil.copytree(APPS / "plus", app, dirs_exist_ok=True)
                        (app / "main.go").write_text('''package main
import "github.com/microcosm-cc/bluemonday"
func main() {
    first := bluemonday.UGCPolicy()
    first.Sanitize("ordinary input")
    second := bluemonday.UGCPolicy()
    second.AllowElements("select")
    second.Sanitize("ordinary input")
}
''', encoding="utf-8")
                    if label in {"changed-profile", "negated"}:
                        store = folder / "profiles"
                        shutil.copytree(STORE, store, dirs_exist_ok=True)
                        profile = json.loads((store / PROFILE).read_bytes())
                        profile["scenarios"][0]["conditions"][0]["parameters"]["expected"]["literal"] = ["table"]
                        if label == "negated":
                            scenario = profile["scenarios"][0]
                            anchor = deepcopy(scenario["conditions"][0])
                            anchor["id"] = "policy_use"
                            anchor["parameters"]["expected"]["literal"] = ["p"]
                            scenario["conditions"].append(anchor)
                            scenario["logic"] = {"all": [{"condition": "policy_use"},
                                                         {"not": {"condition": "elements"}}]}
                        write(store / PROFILE, profile)
                    path = folder / "analysis.json"
                    command = [sys.executable, "-m", "postsca", "analyze", "--sca-format", "cyclonedx-json",
                               "--sca", "tests/fixtures/sca-evidence/bluemonday-test.cdx.json", "--profiles", str(store),
                               "--project", str(app), "--go", str(GO), "--out", str(path)]
                    if cache := os.environ.get("POSTSCA_TEST_LOCAL_CACHE"):
                        command += ["--cache", cache]
                    done = subprocess.run(command, cwd=ROOT, capture_output=True, timeout=240)
                    if RECORD:
                        write(folder / "command.json", {"argv": command, "cwd": str(ROOT), "exit_code": done.returncode})
                    self.assertEqual(done.returncode, 0, done.stderr)
                    a = json.loads(path.read_bytes())["analysis"]
                    self.assertEqual(a["technical_result"]["status"], "COMPLETE")
                    finding, = a["findings"]
                    self.assertEqual(finding["profile"]["status"], "selected")
                    self.assertEqual(finding["profile"]["revision"], 2)
                    excluded = expected == "FALSE" or label == "negated"
                    self.assertEqual(finding["cve_result"]["verdict"], "EXCLUDED" if excluded else "UNKNOWN")
                    scenario, = finding["scenarios"]
                    row, = [r for r in scenario["condition_results"] if r["condition_id"] == "elements"]
                    self.assertEqual(row["selected_handler"], "configuration.receiver_inventory")
                    self.assertEqual(row["snapshot_id"], a["snapshot_id"])
                    self.assertEqual(row["request"]["request_id"], row["request_id"])
                    self.assertEqual(row["value"], expected, row["basis"])
                    basis = row["basis"]
                    if label in ("conditional", "same-reader-conflict"):
                        self.assertEqual(basis["code"], "repository_setting_unresolved" if label == "conditional"
                                         else "repository_setting_conflict")
                        self.assertNotIn("receiver_inventory", basis)
                        continue
                    proof = basis["receiver_inventory"]
                    self.assertEqual(proof["receiver_binding"], "p")
                    self.assertEqual(len(proof["elements"]), 75 if label == "plus" else 72)
                    self.assertEqual(len(proof["mutation_evidence"]), 1 if label == "plus" else 0)
                    for ev in basis["evidence"]:
                        source = Path(ev["file"]).read_bytes()
                        self.assertEqual(ev["sha256"], hashlib.sha256(source).hexdigest())
                        self.assertLessEqual(ev["column"], len(source.splitlines()[ev["line"] - 1]) + 1)
                    for pointer, symbol in (("call_evidence", ".Sanitize("), ("origin_evidence", ".UGCPolicy(")):
                        ev = basis["evidence"][proof[pointer]]
                        self.assertEqual(Path(ev["file"]), app / "main.go")
                        line = Path(ev["file"]).read_bytes().splitlines()[ev["line"] - 1]
                        self.assertTrue(line[:ev["column"]].endswith(symbol.encode()), ev)
                    response = {key: row[key] for key in ("protocol_version", "request_id", "snapshot_id", "status", "basis")}
                    validate_response(response, row["request"])
                    if excluded:
                        self.assertEqual(scenario["invariant_evaluation"]["decisive_conditions"], ["elements"])
                        coverage = basis["call_coverage"]
                        self.assertTrue(coverage["calls_complete"] and coverage["states_complete"])
                        self.assertEqual(coverage["receiver_sites"], [proof])
                        for field, invalid in (("states_complete", False), ("receiver_sites", []),
                                               ("module", "example.org/other"), ("scope_evidence", [len(basis["evidence"])])):
                            altered = deepcopy(response)
                            altered["basis"]["call_coverage"][field] = invalid
                            with self.subTest(field=field), self.assertRaises(ProtocolError):
                                validate_response(altered, row["request"])
                    altered = deepcopy(response)
                    altered["basis"]["receiver_inventory"]["origin_evidence"] = len(basis["evidence"])
                    with self.assertRaises(ProtocolError):
                        validate_response(altered, row["request"])
                    with self.assertRaises(ProtocolError):
                        validate_response({**response, "status": "FALSE" if expected == "TRUE" else "TRUE"}, row["request"])


if __name__ == "__main__":
    parser = argparse.ArgumentParser(add_help=False)
    parser.add_argument("--record", type=Path)
    args, extra = parser.parse_known_args()
    RECORD = args.record.resolve() if args.record else None
    unittest.main(argv=[sys.argv[0], *extra])
