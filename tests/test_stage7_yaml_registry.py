"""Read the pinned YAML profile in the registry and check what it actually supports."""
import argparse
import hashlib
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

from tests.test_operation_contract import GO, ROOT
from tests.test_prepare import resolve_pointer


RECORD = None
CACHE = ROOT / ".postsca-cache"
HISTORY = {"1": "b8e4ab497b50ad392d846c2ac1a8b2c39778778107ef5db67e6dd0d197bec5b1",
           "2": "3a14cb2766fb91e13d8a26140953fd29568a9455947505952164b3dcf1d71fd0"}


def sha(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def write(path, payload):
    path.write_text(json.dumps(payload, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")


@unittest.skipUnless(GO, "Requires a Go toolchain and the saved Go module dependencies")
class YAMLRegistryTests(unittest.TestCase):
    def test_pinned_profile_without_compatibility_fallback(self):
        profiles = ROOT / "tests/fixtures/registry"
        folder = profiles / "CVE-2019-11254"
        files_before = {p.stem: sha(p) for p in folder.glob("*.json")}
        self.assertEqual({rev: files_before[rev] for rev in HISTORY}, HISTORY)
        index_before = sha(profiles / "index.json")
        with tempfile.TemporaryDirectory() as tmp:
            output = RECORD or Path(tmp)
            output.mkdir(parents=True, exist_ok=True)
            runs = []
            for label, project in (("yplus", "http"), ("yminus", "literal"), ("yunknown", "file"), ("fixed", "fixed")):
                with self.subTest(control=label):
                    path = output / (label + ".json")
                    cmd = [sys.executable, "-m", "postsca", "analyze", "--analysis-mode", "registry",
                           "--sca-format", "cyclonedx-json", "--sca", "tests/fixtures/sca-evidence/trivy-yaml-http.cdx.json",
                           "--profiles", "tests/fixtures/registry", "--project", "tests/fixtures/yaml/" + project,
                           "--cache", str(CACHE), "--go", str(GO), "--out", str(path)]
                    run = subprocess.run(cmd, cwd=ROOT, capture_output=True, timeout=300)
                    (output / (label + ".log")).write_bytes(run.stdout + run.stderr)
                    self.assertEqual(run.returncode, 0, run.stderr)
                    report = json.loads(path.read_bytes())
                    analysis = report["analysis"]
                    row, = [r for r in analysis["findings"] if r["profile"]["status"] == "selected"]
                    sca_row = resolve_pointer(report, row["finding_ref"])
                    self.assertEqual((sca_row["cve"], sca_row["component_name"]),
                                     ("CVE-2019-11254", "gopkg.in/yaml.v2"))
                    self.assertEqual((row["profile"]["revision"], row["profile"]["sha256"]), (2, HISTORY["2"]))
                    self.assertEqual((analysis["analysis_mode"], analysis["technical_result"]["status"]),
                                     ("registry", "COMPLETE"))
                    scenario, = row["scenarios"]
                    self.assertEqual(scenario["collection_mode"], "projected_registry")
                    checks = {r["condition_id"]: r for r in scenario["condition_results"]}
                    self.assertEqual(set(checks), {"called", "controlled", "shape"})
                    called = checks["called"]
                    expected_called = "UNKNOWN" if label == "yunknown" else "TRUE"
                    self.assertEqual((called["selected_handler"], called["value"], called["basis"]["code"]),
                                     ("operation.reachable", expected_called,
                                      "reachability_incomplete" if label == "yunknown" else "reachable_call_chain"))
                    evidence = called["basis"]["evidence"]
                    if label == "yunknown":
                        # The trace continues into both branches of os.ReadFile.
                        # Locate the server evidence independently of their order.
                        server = [point for point in evidence if "served instance" in point["detail"]]
                        self.assertEqual(len(server), 1)
                        site = server[0]
                        self.assertTrue(any("net/http.Error" in point["detail"] for point in evidence))
                    else:
                        site = evidence[-1]
                    source = Path(site["file"])
                    self.assertEqual(sha(source), site["sha256"])
                    line = source.read_bytes().splitlines()[site["line"] - 1]
                    if label == "yunknown":
                        self.assertTrue(line[:site["column"] - 1].rstrip().endswith(b"ListenAndServe"))
                    else:
                        self.assertTrue(line[:site["column"] - 1].rstrip().endswith(b"yamlUnmarshal"))
                    control = checks["controlled"]
                    self.assertEqual(control["selected_handler"], "data_control.http_argument")
                    self.assertEqual(control["completion"], "completed")
                    self.assertEqual(control["value"], "UNKNOWN" if label == "yunknown" else "FALSE" if label == "yminus" else "TRUE")
                    if label != "yunknown":
                        self.assertEqual(called["basis"]["http_path"]["path_id"], control["basis"]["http_path"]["path_id"])
                        self.assertEqual(control["basis"]["http_path"]["argument_index"], 0)
                    fact = checks["shape"]
                    expected_shape = {"yplus": "TRUE", "yminus": "FALSE"}.get(label, "UNKNOWN")
                    self.assertEqual((fact["value"], fact["completion"], fact["selected_handler"]),
                                     (expected_shape, "completed", "data_property.parser_class"))
                    self.assertEqual(fact["basis"]["code"],
                                     "parser_class_unknown" if expected_shape == "UNKNOWN" else "parser_class_known")
                    params = fact["request"]["condition"]["parameters"]
                    self.assertEqual(params["expected"], {"literal": "yaml.scanner_pathological_nesting"})
                    self.assertEqual((params["feature"], params["interpretation"]), ("yaml.input", "feasible"))
                    self.assertTrue(fact["basis"]["reason"].strip())
                    if expected_shape != "UNKNOWN":
                        proof = fact["basis"]["parser_class"]
                        self.assertEqual(proof["path_id"], called["basis"]["http_path"]["path_id"])
                        self.assertEqual(proof["argument_index"], 0)
                        self.assertEqual(fact["inspected_scope"]["class_proof_pointer"], "/basis/parser_class")
                        self.assertEqual(fact["basis"]["evidence"][proof["target_evidence"]]["sha256"], site["sha256"])
                    ledger = scenario["fact_ledger"]
                    self.assertEqual(ledger["snapshot_id"], analysis["snapshot_id"])
                    if label == "yplus":
                        self.assertNotIn("joint_gap", ledger)
                        observation, = ledger["joint_observations"]
                        self.assertEqual(observation["value"], "TRUE")
                        check = resolve_pointer(report, observation["check_ref"])
                        self.assertEqual(check["request"]["query"], "joint_feasibility")
                        self.assertEqual(observation["case_refs"], check["request"]["cases"])
                        proof = check["response"]["basis"]["http_joint"]
                        self.assertEqual(proof["case_refs"], check["request"]["cases"])
                        self.assertEqual(proof["common_witness"]["sha256"], checks["shape"]["basis"]["parser_class"]["witness"]["sha256"])
                        self.assertEqual(len(observation["fact_ids"]), 3)
                    else:
                        self.assertFalse(any(item["value"] == "TRUE" for item in ledger["joint_observations"]))
                        if gap := ledger.get("joint_gap"):
                            self.assertEqual(gap["value"], "UNKNOWN")
                            self.assertEqual(resolve_pointer(report, gap["condition_results_ref"]), scenario["condition_results"])
                            profile = json.loads((folder / "2.json").read_bytes())
                            self.assertEqual(resolve_pointer(profile, gap["profile_logic_pointer"]), profile["scenarios"][0]["logic"])
                            self.assertEqual(gap["unresolved_fact_ids"], [fact["fact_id"] for fact in ledger["facts"] if fact["value"] == "UNKNOWN"])
                    for fact in ledger["facts"]:
                        self.assertEqual(fact["request_id"], resolve_pointer(report, fact["result_ref"])["request_id"])
                        self.assertEqual(fact["value"], checks[fact["condition_id"]]["value"])
                    verdict = row["cve_result"]
                    self.assertEqual(verdict["verdict"], "EXCLUDED" if label == "fixed" else "EXPLOITATION_POSSIBLE" if label == "yplus" else "UNKNOWN")
                    if label == "fixed":
                        self.assertEqual(verdict["reason_code"], "version_not_affected")
                    sessions = [c for c in analysis["commands"] if "--session" in c["command"]]
                    self.assertEqual(len(sessions), 1)
                    self.assertFalse(any(c["command"][0] == sessions[0]["command"][0] and len(c["command"]) == 1
                                         for c in analysis["commands"]), "A separate legacy collector was run")
                    runs.append({"control": label, "command": cmd, "exit_code": run.returncode, "report": path.name,
                                 "report_sha256": sha(path), "profile_sha256": row["profile"]["sha256"],
                                 "collection_mode": scenario["collection_mode"], "verdict": verdict["verdict"],
                                 "joint": [j["value"] for j in ledger["joint_observations"]] or ["UNKNOWN"],
                                 "reason_code": verdict["reason_code"], "conditions": {
                                     k: {"value": r["value"], "handler": r["selected_handler"], "basis": r["basis"]["code"],
                                         "reason": r["basis"]["reason"]} for k, r in checks.items()}})
            self.assertEqual(sha(profiles / "index.json"), index_before)
            self.assertEqual({p.stem: sha(p) for p in folder.glob("*.json")}, files_before)
            write(output / "runs.json", {"controls": runs, "profile_history_sha256": HISTORY,
                                         "index_sha256_before_and_after": index_before})


if __name__ == "__main__":
    parser = argparse.ArgumentParser(add_help=False)
    parser.add_argument("--record", type=Path)
    parser.add_argument("--cache", type=Path)
    args, extra = parser.parse_known_args()
    RECORD = args.record.resolve() if args.record else None
    if args.cache:
        CACHE = args.cache.resolve()
    unittest.main(argv=[sys.argv[0], *extra])
