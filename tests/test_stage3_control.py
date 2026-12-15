"""Run finite local interventions, then analyze only their archived observations."""
import argparse
import copy
import hashlib
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

from postsca.control_experiment import load_experiment
from tests.test_operation_contract import GO, ROOT


FIXTURE = ROOT / "tests/fixtures/stage3-control"
RECORD = None
EXPECTED = {"direct": ("TRUE", "TRUE"), "suffix": ("TRUE", "FALSE"), "literal": ("FALSE", "FALSE"),
            "rights-unknown": ("UNKNOWN", "UNKNOWN"), "partial": ("UNKNOWN", "UNKNOWN"),
            "confounded": ("UNKNOWN", "UNKNOWN")}


def raw_sha(raw):
    return hashlib.sha256(raw).hexdigest()


class TrialIntegrityTests(unittest.TestCase):
    def test_source_rights_and_domains_are_bound_to_the_observed_design(self):
        original = FIXTURE / "recordings/rights-unknown.json"
        doc = json.loads(original.read_bytes())
        name = doc["provenance"]["locator"][7:] + ".jsonl"
        with tempfile.TemporaryDirectory() as tmp:
            work = Path(tmp)
            raw = (original.parent / name).read_bytes()
            (work / name).write_bytes(raw)
            for key, change in (("authority", "writable"), ("target_domain", ["f"*64, "e"*64])):
                with self.subTest(key=key):
                    bad = copy.deepcopy(doc)
                    bad[key] = change
                    (work / "bad.json").write_text(json.dumps(bad), encoding="utf-8")
                    with self.assertRaisesRegex(ValueError, "design"):
                        load_experiment(work / "bad.json", None)
            (work / "bad.json").write_bytes(original.read_bytes())
            (work / name).write_bytes(raw + b"\n")
            with self.assertRaisesRegex(ValueError, "SHA-256"):
                load_experiment(work / "bad.json", None)


@unittest.skipUnless(GO, "Control trials use the compiled test executable")
class ControlCLITests(unittest.TestCase):
    def test_six_designs_and_two_target_apis(self):
        with tempfile.TemporaryDirectory() as tmp:
            self.run_trials(RECORD or Path(tmp))

    def command(self, cmd, label, out):
        run = subprocess.run(cmd, cwd=ROOT, capture_output=True, timeout=240)
        if RECORD:
            (out / (label + "-command.json")).write_text(json.dumps({"argv":cmd,"exit_code":run.returncode}, indent=2)+"\n",
                                                       encoding="utf-8")
        self.assertEqual(run.returncode, 0, run.stderr.decode(errors="replace"))

    def run_trials(self, out):
        records = out / "observations"
        self.command([sys.executable, "scripts/record-control-experiment.py", "--go", str(GO), "--out", str(records)],
                     "capture", out)
        journal = json.loads((records / "recording.json").read_bytes())
        launched = {row["variant"]: row for row in journal["recordings"]}
        self.assertNotEqual(journal["domain_rejection"]["exit_code"], 0)
        self.assertEqual(journal["domain_rejection"]["emitted_observations"], 0)
        summary = {}
        for variant, expected in EXPECTED.items():
            with self.subTest(variant=variant):
                doc_file = records / (variant + ".json")
                doc = json.loads(doc_file.read_bytes())
                report_file = out / (variant + ".json")
                self.command([sys.executable, "-m", "postsca", "analyze", "--project", str(FIXTURE / "app"),
                              "--profiles", str(FIXTURE / "profiles"), "--sca-format", "cyclonedx-json",
                              "--sca", str(FIXTURE / "input.cdx.json"), "--go", str(GO), "--out", str(report_file),
                              "--control-experiment", str(doc_file)], variant, out)
                analysis = json.loads(report_file.read_bytes())["analysis"]
                self.assertEqual(analysis["technical_result"]["status"], "COMPLETE")
                observed = analysis["control_experiment"]
                self.assertEqual(observed["build_id"], observed["expected_build_id"])
                self.assertEqual(observed["snapshot_id"], observed["analyzed_target"]["snapshot_id"])
                self.assertEqual(observed["sha256"], raw_sha(doc_file.read_bytes()))
                raw_file = records / (doc["provenance"]["locator"][7:] + ".jsonl")
                self.assertEqual(raw_sha(raw_file.read_bytes()), observed["raw_sha256"])
                rows = [json.loads(line) for line in raw_file.read_bytes().splitlines()]
                values = launched[variant]["argv"][3:]
                self.assertCountEqual(values, ["right"] if variant == "partial" else ["left", "right"])
                sent = [raw_sha(value.encode("utf-8")) for value in values]
                self.assertEqual(sent, launched[variant]["input_sha256_in_argv_order"])
                for symbol in ("Show", "Log"):
                    self.assertEqual([r["value_in"] for r in rows if r["target"]["symbol"] == symbol], sent)
                finding, = analysis["findings"]
                self.assertEqual(finding["cve_result"]["verdict"], "UNKNOWN")
                result = {}
                seen = set()
                for scenario in finding["scenarios"]:
                    name = scenario["scenario_id"]
                    target = {"display":"Show", "audit":"Log"}[name]
                    idx = 0 if name == "display" else 1
                    trials = [r for r in rows if r["target"]["symbol"] == target and r["argument_index"] == idx]
                    self.assertGreater(len(trials), 0)
                    by_condition = {r["condition_id"]: r for r in scenario["condition_results"]}
                    result[name] = []
                    for mode, value in zip(("influence","choose"), expected, strict=True):
                        row = by_condition[mode]
                        self.assertEqual(row["selected_handler"], "data_control.finite_trials")
                        self.assertEqual((row["value"],row["status"]), (value,value))
                        self.assertGreater(len(row["basis"]["reason"]), 10)
                        request = row["request"]
                        self.assertNotIn(row["request_id"], seen)
                        seen.add(row["request_id"])
                        self.assertEqual(row["request_id"], request["request_id"])
                        self.assertEqual(row["snapshot_id"], analysis["snapshot_id"])
                        self.assertEqual(request["snapshot_id"], row["snapshot_id"])
                        self.assertEqual(request["external_refs"], [{"kind":"context","snapshot_id":row["snapshot_id"],
                                                                  "sha256":observed["sha256"]}])
                        bindings = {b["id"]: b["selector"] for b in request["bindings"]}
                        self.assertEqual(bindings["payload"]["index"], idx)
                        self.assertEqual(bindings["target"]["names"], [target])
                        self.assertEqual(bindings["source_call"]["names"], ["Read"])
                        if value != "UNKNOWN":
                            self.assertIn(doc["run_id"],row["basis"]["reason"])
                            self.assertIn(observed["raw_sha256"],row["basis"]["reason"])
                            proof = row["basis"]["evidence"]
                            self.assertEqual(len(proof), 3)
                            for point in proof:
                                site = "source_site" if "result[0]" in point["detail"] else "target_site"
                                self.assertEqual(point["line"], trials[0][site]["line"])
                                data = Path(point["file"]).read_bytes()
                                self.assertEqual(point["sha256"],raw_sha(data))
                                line = data.splitlines()[point["line"]-1]
                                expected_token = b"out" if "expression" in point["detail"] else b"("
                                self.assertTrue(line[point["column"]-1:].startswith(expected_token))
                        if variant == "rights-unknown":
                            self.assertIn("actor",row["basis"]["reason"])
                        if variant == "confounded":
                            self.assertIn("isolated",row["basis"]["reason"])
                        if variant == "partial":
                            self.assertRegex(row["basis"]["reason"],"incomplete|exhaust")
                        result[name].append({"mode":mode,"status":row["status"],"code":row["basis"]["code"]})
                self.assertEqual(set(result), {"audit","display"})
                summary[variant] = {"scenarios":result,"cve":finding["cve_result"]["verdict"],
                                    "source_domain":doc["source_domain"],"target_domain":doc["target_domain"],
                                    "authority":doc["authority"],"complete":doc["complete"],"isolated":doc["isolated"]}
        if RECORD:
            (out / "summary.json").write_text(json.dumps(summary,indent=2)+"\n",encoding="utf-8")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(add_help=False)
    parser.add_argument("--record", type=Path)
    options, argv = parser.parse_known_args()
    if options.record:
        RECORD=options.record.resolve()
        RECORD.mkdir(exist_ok=True, parents=True)
    unittest.main(argv=[__file__,*argv])
