"""Keep build-version decisions independent of SCA order after a real helper EOF."""
import argparse
from hashlib import sha256
import json
from pathlib import Path
import shutil
import tempfile
import unittest

from tests.test_planner_eof import FIXTURE, GO, invoke_cutoff, mixed_store
from tests.test_prepare import resolve_pointer


YAML = "CVE-2019-11254"
CONTROL = "CVE-2099-0001"
YAML_FIRST = FIXTURE / "two-findings.cdx.json"
YAML_SECOND = FIXTURE / "two-findings-reversed.cdx.json"
RECORD = None
BASELINE = False


@unittest.skipUnless(GO, "These finding-order controls require Go")
class FindingOrderTests(unittest.TestCase):
    def assert_source_order(self, sca, report):
        original = json.loads(sca.read_bytes())
        self.assertEqual(report["source"]["sha256"], sha256(sca.read_bytes()).hexdigest())
        ids = [v["id"] for v in original["vulnerabilities"]]
        self.assertEqual([f["cve"] for f in report["findings"]], ids)
        rows = {}
        for i, (cve, row) in enumerate(zip(ids, report["analysis"]["findings"], strict=True)):
            self.assertEqual(row["finding_ref"], f"/findings/{i}")
            finding = resolve_pointer(report, row["finding_ref"])
            self.assertEqual(row["source_refs"], finding["source_refs"])
            refs = row["source_refs"]
            self.assertEqual(refs["vulnerability"], f"/vulnerabilities/{i}")
            self.assertEqual(resolve_pointer(original, refs["vulnerability"])["id"], cve)
            self.assertEqual(refs["affect"], f"/vulnerabilities/{i}/affects/0")
            component = resolve_pointer(original, refs["component"])
            self.assertEqual(component["bom-ref"], resolve_pointer(original, refs["affect"])["ref"])
            self.assertEqual(component["name"], finding["component_name"])
            rows[cve] = row
        return rows

    def assert_interruption(self, control, analysis, events, project):
        scenario, = control["scenarios"]
        first, second = scenario["condition_results"]
        self.assertEqual([e["event"] for e in events], ["helper_started", "forwarded", "forwarded",
                                                       "helper_closed_before_response"])
        response = events[2]["response"]
        self.assertEqual((first["condition_id"], first["status"], first["completion"]),
                         ("first_present", "TRUE", "completed"))
        for k, v in response.items():
            self.assertEqual(first[k], v)
        site, = first["basis"]["evidence"]
        source = project / "main.go"
        self.assertEqual(Path(site["file"]), source)
        self.assertEqual(site["sha256"], sha256(source.read_bytes()).hexdigest())
        line = source.read_bytes().splitlines()[site["line"] - 1]
        self.assertTrue(line[:site["column"]].endswith(b"First("))
        self.assertEqual((second["condition_id"], second["status"], second["basis"]["code"], second["completion"]),
                         ("second_present", "UNKNOWN", "check_interrupted", "interrupted"))
        self.assertEqual(second["request_id"], events[3]["request_id"])
        self.assertNotEqual(first["request_id"], second["request_id"])
        self.assertEqual({first["snapshot_id"], second["snapshot_id"], events[3]["snapshot_id"]},
                         {analysis["snapshot_id"]})

    def test_manifest_and_finding_order_after_eof(self):
        original = json.loads(YAML_FIRST.read_bytes())
        original["vulnerabilities"].reverse()
        self.assertEqual(original, json.loads(YAML_SECOND.read_bytes()))
        with tempfile.TemporaryDirectory(prefix="order-eof-") as temp:
            workspace = RECORD or Path(temp)
            project = workspace / "app"
            shutil.copytree(FIXTURE / "app", project)
            store = mixed_store(workspace / "profiles")
            manifest = project / "go.mod"
            initial = manifest.read_bytes()
            initial_files = {str(project / name): sha256((project / name).read_bytes()).hexdigest()
                             for name in ("go.mod", "go.sum")}
            for change in ((False,) if BASELINE else (False, True)):
                for sca, order in ((YAML_FIRST, "yaml-first"), (YAML_SECOND, "yaml-second")):
                    label = ("changed-" if change else "unchanged-") + order
                    with self.subTest(case=label):
                        dest = workspace / label
                        dest.mkdir()
                        manifest.write_bytes(initial)
                        proc, report, events = invoke_cutoff(project, store, sca, dest, change_manifest=change,
                                                             record=RECORD is not None)
                        analysis = report["analysis"]
                        self.assertEqual(proc.returncode, 2, proc.stderr)
                        self.assertEqual(analysis["technical_result"]["status"], "ERROR")
                        diagnostics = analysis["technical_result"]["diagnostics"]
                        self.assertTrue(any(d["code"] == "go_analysis_failed" and "stdout" in d["message"]
                                            for d in diagnostics), diagnostics)
                        self.assertEqual([d["code"] for d in diagnostics if d["code"] == "build_integrity_failed"],
                                         ["build_integrity_failed"] if change else [])
                        if change:
                            self.assertTrue(any("go.mod" in d["message"] for d in diagnostics))
                        self.assertEqual(events[-1]["manifest_edited"], change)
                        self.assertEqual(manifest.read_bytes() != initial, change)
                        self.assertEqual({str(Path(f["path"])): f["sha256"] for f in analysis["input_files"]},
                                         initial_files)
                        rows = self.assert_source_order(sca, report)
                        self.assert_interruption(rows[CONTROL], analysis, events, project)
                        module, = [m for m in analysis["loaded_modules"] if m["Path"] == "gopkg.in/yaml.v2"]
                        self.assertEqual(module["Version"], "v2.2.8")
                        yaml = rows[YAML]
                        self.assertEqual((yaml["profile"]["status"], yaml["profile"]["revision"]), ("selected", 2))
                        cve = yaml["cve_result"]
                        if BASELINE and sca == YAML_SECOND:
                            self.assertEqual((cve["verdict"], cve["reason_code"]), ("UNKNOWN", "technical_error"))
                            continue
                        applicability = yaml["applicability"]
                        self.assertEqual(applicability["selected_module"]["Version"], "v2.2.8")
                        self.assertEqual(applicability["value"], "UNKNOWN" if change else "FALSE")
                        if change:
                            self.assertEqual((cve["verdict"], cve["reason_code"]), ("UNKNOWN", "build_integrity_failed"))
                        else:
                            self.assertEqual((cve["verdict"], cve["reason_code"]), ("EXCLUDED", "version_not_affected"))
                        self.assertEqual(analysis["module_integrity"], "all modules verified")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(add_help=False)
    parser.add_argument("--record", type=Path)
    parser.add_argument("--baseline", action="store_true", help="check the two unchanged pre-fix controls")
    opts, extra = parser.parse_known_args()
    BASELINE = opts.baseline
    if opts.record:
        RECORD = opts.record.resolve()
        RECORD.mkdir(parents=True, exist_ok=True)
    unittest.main(argv=[__file__, *extra])
