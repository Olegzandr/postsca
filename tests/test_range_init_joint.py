"""A single HTTP label call must carry its own reachability and joint proofs."""
import argparse
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import unittest

from postsca.wire_protocol import validate_response
from tests.test_http_instances import FIXTURE, save, sha
from tests.test_operation_contract import GO, ROOT


RECORD = None
PROGRAM = """package main

import (
    "io"
    "net/http"
    EXTRA_IMPORT
    api "example.org/http-joint-api"
)

var enabled bool

func init() { INIT_BODY }

func main() {
    mux := http.NewServeMux()
    mux.Handle("/", http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
        if !enabled { return }
        raw, err := io.ReadAll(r.Body)
        if err != nil { return }
        for range BOUND {
            api.Label(string(raw), "")
        }
    }))
    _ = http.ListenAndServe("127.0.0.1:8080", mux)
}
"""


@unittest.skipUnless(GO, "Requires the pinned local Go toolchain and offline module proxy")
class RangeInitJointTests(unittest.TestCase):
    def test_reachability_and_joint_belong_to_the_same_instance(self):
        controls = (
            ("one", "1", "enabled = true", "TRUE"),
            ("disabled", "1", "enabled = false", "FALSE"),
            ("zero", "0", "enabled = true", "FALSE"),
            ("repeated_site", "2", "enabled = true", "UNKNOWN"),
            ("unknown_bound", "r.ContentLength", "enabled = true", "UNKNOWN"),
            ("unknown_init", "1", 'if os.Getenv("LABEL_SETTING") != "" { enabled = true }', "UNKNOWN"),
        )
        with tempfile.TemporaryDirectory() as tmp:
            directory = RECORD or Path(tmp)
            for name, bound, init, expected in controls:
                with self.subTest(control=name):
                    out = directory / name
                    app = out / "app"
                    app.mkdir(parents=True, exist_ok=True)
                    for file in ("go.mod", "go.sum"):
                        shutil.copyfile(FIXTURE / "app" / file, app / file)
                    program = PROGRAM.replace("EXTRA_IMPORT", '"os"' if name == "unknown_init" else "")
                    (app / "main.go").write_text(program.replace("INIT_BODY", init).replace("BOUND", bound),
                                                 encoding="utf-8")
                    report = out / "analysis.json"
                    argv = [sys.executable, "-B", "-m", "postsca", "analyze",
                            "--sca-format", "cyclonedx-json", "--sca", str(FIXTURE / "input.cdx.json"),
                            "--profiles", str(FIXTURE / "profiles/label-ordinary"), "--project", str(app),
                            "--analysis-mode", "registry", "--go", str(GO), "--out", str(report)]
                    if cache := os.environ.get("POSTSCA_TEST_LOCAL_CACHE"):
                        argv.extend(["--cache", cache])
                    proc = subprocess.run(argv, cwd=ROOT, capture_output=True, timeout=180)
                    if RECORD:
                        save(out / "command.json", {"cwd": str(ROOT), "argv": argv, "exit_code": proc.returncode})
                        (out / "stderr.log").write_bytes(proc.stderr)
                    self.assertEqual(proc.returncode, 0, proc.stderr.decode(errors="replace"))
                    analysis = json.loads(report.read_bytes())["analysis"]
                    self.assertEqual(analysis["technical_result"]["status"], "COMPLETE")
                    finding, = analysis["findings"]
                    self.assertEqual(finding["applicability"]["value"], "TRUE")
                    scenario, = finding["scenarios"]
                    search = scenario["instance_search"]
                    validate_response(search["response"], search["request"])
                    inventory = search["response"]["basis"]["instances"]
                    instances = inventory["instances"]
                    reachable, = [c for c in scenario["condition_results"] if c["condition_id"] == "reachable"]
                    joints = scenario.get("joint_checks", [])
                    if RECORD:
                        save(out / "summary.json", {
                            "control": name, "snapshot_id": analysis["snapshot_id"], "report_sha256": sha(report),
                            "reachability": reachable["value"], "reachability_basis": reachable["basis"]["code"],
                            "reachability_request_id": reachable["request_id"],
                            "conditions": {c["condition_id"]: c["value"] for c in scenario["condition_results"]},
                            "instance_refs": [i["instance_ref"] for i in instances],
                            "path_ids": [i["seed"]["path_id"] for i in instances],
                            "enumeration_complete": inventory["search_complete"], "reasons": inventory["reasons"],
                            "joint": [{"request_id": c["request"]["request_id"], "value": c["response"]["status"],
                                       "path_id": c["response"]["basis"]["http_joint"]["seed"]["path_id"]}
                                      for c in joints], "verdict": scenario["verdict"]})
                    self.assertEqual(reachable["value"], expected, reachable["basis"])
                    if expected == "TRUE":
                        instance, = instances
                        check, = joints
                        candidate, = [c for c in scenario["candidates"] if c["candidate_id"] == check["candidate_id"]]
                        request, response = check["request"], check["response"]
                        validate_response(response, request)
                        receipt = response["basis"]["http_joint"]
                        self.assertEqual(response["status"], "TRUE")
                        self.assertEqual(candidate["joint_feasibility"], "TRUE")
                        self.assertEqual(candidate["verdict"], "EXPLOITATION_POSSIBLE")
                        self.assertEqual(request["query"], "joint_feasibility")
                        self.assertEqual(request["snapshot_id"], analysis["snapshot_id"])
                        self.assertEqual(candidate["joint_request_id"], request["request_id"])
                        self.assertEqual(candidate["instance_ref"], instance["instance_ref"])
                        self.assertEqual(reachable["instance_ref"], instance["instance_ref"])
                        self.assertEqual(reachable["basis"]["http_path"]["path_id"], instance["seed"]["path_id"])
                        self.assertEqual(receipt["seed"]["path_id"], instance["seed"]["path_id"])
                        self.assertEqual({r["request_id"] for r in receipt["cases"]},
                                         {r["request_id"] for r in scenario["condition_results"]})
                        for case in receipt["cases"]:
                            self.assertEqual(case["request"]["instance_ref"], instance["instance_ref"])
                            self.assertEqual(case["request"]["snapshot_id"], analysis["snapshot_id"])
                    else:
                        self.assertFalse(instances)
                        self.assertFalse(joints)
                        self.assertEqual(inventory["search_complete"], expected == "FALSE")
                        self.assertEqual(scenario["verdict"], "EXCLUDED" if expected == "FALSE" else "UNKNOWN")
                        if name == "repeated_site":
                            reason, = inventory["reasons"]
                            self.assertEqual(reason["code"], "unsupported_continuation")
                            self.assertIn("instance", reason["reason"])
            if RECORD:
                summaries = []
                for name, *_ in controls:
                    summary = json.loads((directory / name / "summary.json").read_bytes())
                    summaries.append({**summary, "report": f"{name}/analysis.json", "command": f"{name}/command.json"})
                save(directory / "results.json", summaries)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(add_help=False)
    parser.add_argument("--record", type=Path)
    args, extra = parser.parse_known_args()
    RECORD = args.record.resolve() if args.record else None
    unittest.main(argv=[sys.argv[0], *extra])
