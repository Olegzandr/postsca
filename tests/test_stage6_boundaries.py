"""A damaged event recording invalidates only the claims which depend on it."""
import argparse
from copy import deepcopy
import hashlib
import json
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import unittest

from postsca.analysis_protocol import ProtocolError
from postsca.wire_protocol import validate_response
from scripts.record_sequence_demo import FIXTURE, record, recording_session, write_json
from tests.test_operation_contract import GO, ROOT


RECORD = None


class EvidenceCorrelation(unittest.TestCase):
    def test_foreign_bindings_or_trace_cannot_support_sequence(self):
        digest = "a" * 64
        identity = {"protocol_version": "2.0.0", "request_id": "order", "snapshot_id": "snap"}
        req = {**identity, "condition": {"kind": "sequence",
               "parameters": {"events": ["opened", "closed"], "context": "runtime"}},
               "external_refs": [{"kind": "trace", "sha256": digest}]}
        proof = {"run_id": "run", "first_binding": "opened", "second_binding": "closed",
                 "context_binding": "runtime", "trace_sha256": digest, "raw_sha256": digest, "pairs": []}
        def check(data):
            validate_response({**identity, "status": "UNKNOWN", "basis": {"code": "sequence_unresolved",
                              "reason": "No recorded pair", "evidence": [], "sequence": data}}, req)
        check(proof)
        for field, change in (("trace_sha256", "b" * 64), ("first_binding", "unrelated"),
                              ("context_binding", "other")):
            with self.subTest(field=field), self.assertRaises(ProtocolError):
                check({**proof, field: change})


@unittest.skipUnless(GO, "Requires the native Go toolchain")
class RecordedBoundaries(unittest.TestCase):
    def test_valid_but_unregistered_profiles(self):
        with tempfile.TemporaryDirectory() as tmp:
            for folder, api, cid in (("stage6-sequence", "ledger", "before"),
                                     ("stage6-protection", "functions", "barrier")):
                with self.subTest(api=api):
                    fixture = ROOT / "tests/fixtures" / folder
                    work = (RECORD or Path(tmp)) / ("unsupported-" + api)
                    store = work / "profiles"
                    shutil.copytree(fixture / "profiles", store, dirs_exist_ok=True)
                    path = store / api / "1.json"
                    profile = json.loads(path.read_bytes())
                    scenario, = profile["scenarios"]
                    if cid == "before":
                        root = next(b for b in scenario["bindings"] if b["id"] == "runtime")
                        root["selector"]["name"] = "deployment"
                    else:
                        prop = next(c for c in scenario["conditions"] if c["id"] == "reserved")
                        prop["parameters"].update(operator="ne", expected={"literal": "plain"})
                    write_json(path, profile)
                    report = work / "analysis.json"
                    cmd = [sys.executable, "-m", "postsca", "analyze", "--sca-format", "cyclonedx-json",
                           "--sca", str(fixture / (api + ".cdx.json")), "--profiles", str(store),
                           "--project", str(fixture / api), "--go", str(GO), "--out", str(report)]
                    proc = subprocess.run(cmd, cwd=ROOT, capture_output=True, timeout=240)
                    write_json(work / "command.json", {"argv": cmd, "exit_code": proc.returncode})
                    self.assertEqual(proc.returncode, 0, proc.stderr)
                    finding, = json.loads(report.read_bytes())["analysis"]["findings"]
                    self.assertEqual(finding["profile"]["status"], "selected", finding["profile"])
                    assessed, = finding["scenarios"]
                    row = next(c for c in assessed["condition_results"] if c["condition_id"] == cid)
                    self.assertEqual((row["value"], row["basis"]["code"], row["selected_handler"]),
                                     ("UNKNOWN", "unsupported", None))

    def test_local_failure_and_independent_facts(self):
        cache = ROOT / ".postsca-cache"
        with tempfile.TemporaryDirectory() as tmp:
            output = RECORD or Path(tmp)
            output.mkdir(parents=True, exist_ok=True)
            with recording_session("ledger", GO, cache) as session:
                doc = record(session, "forward", output)
                other = record(session, "first-only", output / "other-run")
            sidecar = output / (doc["provenance"]["locator"].split(":")[1] + ".json")
            original = sidecar.read_bytes()
            store = output / "profiles"
            shutil.copytree(FIXTURE / "profiles", store, dirs_exist_ok=True)
            path = store / "ledger/1.json"
            profile = json.loads(path.read_bytes())
            scenario = profile["scenarios"][0]
            scenario["conditions"] = [c for c in scenario["conditions"] if c["id"] in {"present", "before", "adjacent"}]
            scenario["logic"] = {"all": [{"condition": "present"}, {"condition": "adjacent"},
                                         {"not": {"condition": "before"}}]}
            write_json(path, profile)

            for label in ("damaged-recording", "changed-order", "changed-run", "fixed-version"):
                with self.subTest(label=label):
                    changed = deepcopy(doc)
                    raw = original
                    if label == "changed-order":
                        self.assertTrue(changed["order"])
                        changed["order"] = []
                    elif label == "changed-run":
                        changed["run_id"] = other["run_id"]
                    else:
                        raw += b" "
                    case = output / label
                    case.mkdir(exist_ok=True)
                    trace = case / "trace.json"
                    write_json(trace, changed)
                    bad = case / sidecar.name
                    bad.write_bytes(raw)
                    sca, app, profiles = FIXTURE / "ledger.cdx.json", FIXTURE / "ledger", store
                    if label == "fixed-version":
                        sca, app, profiles = (ROOT / "tests/fixtures/sca-evidence/trivy-yaml-http.cdx.json",
                                              ROOT / "tests/fixtures/yaml/fixed", ROOT / "tests/fixtures/registry")
                    dest = case / "analyzed.json"
                    argv = [sys.executable, "-m", "postsca", "analyze", "--sca-format", "cyclonedx-json",
                            "--sca", str(sca), "--profiles", str(profiles), "--project", str(app),
                            "--go", str(GO), "--cache", str(cache), "--trace", str(trace), "--out", str(dest)]
                    run = subprocess.run(argv, cwd=ROOT, capture_output=True, timeout=240)
                    write_json(case / "command.json", {"argv": argv, "exit_code": run.returncode})
                    self.assertEqual(run.returncode, 2, run.stderr)
                    analysis = json.loads(dest.read_bytes())["analysis"]
                    technical = analysis["technical_result"]
                    self.assertEqual(technical["status"], "ERROR")
                    diag = analysis["trace"]["diagnostic"]
                    self.assertIn(diag, technical["diagnostics"])
                    self.assertIn({"changed-order": "/order", "changed-run": "/run_id"}.get(label, "SHA-256"), diag["message"])
                    self.assertEqual(diag["path"], bad.as_posix())
                    finding, = [f for f in analysis["findings"] if f["profile"]["status"] == "selected"]
                    if label == "fixed-version":
                        self.assertEqual(finding["cve_result"]["reason_code"], "version_not_affected")
                        self.assertEqual(finding["cve_result"]["verdict"], "EXCLUDED")
                        continue
                    assessed, = finding["scenarios"]
                    rows = {r["condition_id"]: r for r in assessed["condition_results"]}
                    self.assertEqual(rows["before"]["value"], "UNKNOWN")
                    self.assertEqual(rows["before"]["effective_basis"]["path"], bad.as_posix())
                    self.assertEqual(rows["present"]["value"], "TRUE")
                    for point in rows["present"]["basis"]["evidence"]:
                        self.assertEqual(hashlib.sha256(Path(point["file"]).read_bytes()).hexdigest(), point["sha256"])
                    self.assertTrue(rows["present"]["basis"]["evidence"])
                    self.assertTrue(assessed["candidates"])
                    self.assertEqual({c["logic"] for c in assessed["candidates"]}, {"UNKNOWN"})
                    self.assertEqual(finding["cve_result"]["verdict"], "UNKNOWN")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(add_help=False)
    parser.add_argument("--record", type=Path)
    args, extra = parser.parse_known_args()
    RECORD = args.record.resolve() if args.record else None
    unittest.main(argv=[sys.argv[0], *extra])
