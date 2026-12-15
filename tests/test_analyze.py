"""Real Go source integration controls; no predefined analyzer answers."""

import copy
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
import tempfile
import unittest

from tests.test_prepare import resolve_pointer


ROOT = Path(__file__).resolve().parents[1]
FIXTURES = ROOT / "tests/fixtures/yaml"
REPORT = ROOT / "tests/fixtures/sca-evidence/trivy-yaml-http.cdx.json"
GO = os.environ.get("POSTSCA_GO") or shutil.which("go")
if not GO and (ROOT / ".tools/go/bin/go.exe").is_file():
    GO = str(ROOT / ".tools/go/bin/go.exe")


def assert_repeated_analysis(test, first, second):
    """Independent sessions have fresh IDs. All remaining report bytes must match."""
    # The HTTP report also embeds snapshot-prefixed references and JSON events in stderr.
    references = re.compile(rb'("(?:snapshot_id|case_ref|fact_id)"\s*:\s*"|\\"snapshot_id\\"\s*:\s*\\")([^"\\/]+)')

    def comparable(report):
        snapshot = json.loads(report)["analysis"]["snapshot_id"]
        test.assertIsInstance(snapshot, str)
        test.assertTrue(snapshot)

        def mask(reference):
            test.assertEqual(reference[2], snapshot.encode())
            return reference[1] + b"\0"  # A raw NUL cannot occur in JSON.

        return snapshot, references.sub(mask, report)

    first_id, first_bytes = comparable(first)
    second_id, second_bytes = comparable(second)
    test.assertNotEqual(first_id, second_id)
    test.assertEqual(first_bytes, second_bytes)


class AnalyzeFailureTests(unittest.TestCase):
    def test_missing_go_is_technical_error_with_json_unknown(self):
        with tempfile.TemporaryDirectory(prefix=".analyze-test-", dir=ROOT) as directory:
            output = Path(directory) / "result.json"
            command = [sys.executable, "-m", "postsca", "analyze", "--sca-format", "cyclonedx-json",
                       "--sca", str(REPORT), "--profiles", "tests/fixtures/registry", "--project", str(FIXTURES / "http"),
                       "--go", str(Path(directory) / "absent-go"), "--out", str(output)]
            result = subprocess.run(command, cwd=ROOT, capture_output=True, timeout=30)
            self.assertEqual(result.returncode, 2)
            report = json.loads(output.read_bytes())
            self.assertEqual(report["analysis"]["technical_result"]["status"], "ERROR")
            self.assertTrue(all(r["cve_result"]["verdict"] == "UNKNOWN" for r in report["analysis"]["findings"]))
            selected, = [r for r in report["analysis"]["findings"] if r["profile"]["status"] == "selected"]
            self.assertEqual(selected["cve_result"]["reason_code"], "technical_error")
            self.assertIn("absent-go", selected["cve_result"]["reason"])


@unittest.skipUnless(GO, "Go >=1.26 is required for real Go integration controls; set POSTSCA_GO")
class AnalyzeIntegrationTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.directory = tempfile.TemporaryDirectory(prefix=".analyze-test-", dir=ROOT)
        cls.addClassCleanup(cls.directory.cleanup)
        cls.work = Path(cls.directory.name)
        cls.results = {variant: cls.invoke(FIXTURES / variant, variant + ".json")
                       for variant in ("http", "literal", "file")}

    @classmethod
    def invoke(cls, project, name, *, sca=REPORT, profiles=ROOT / "tests/fixtures/registry"):
        output = cls.work / name
        command = [sys.executable, "-m", "postsca", "analyze", "--sca-format", "cyclonedx-json",
                   "--sca", str(sca), "--profiles", str(profiles), "--project", str(project),
                   "--go", str(GO), "--out", str(output)]
        result = subprocess.run(command, cwd=ROOT, capture_output=True, timeout=240)
        if result.returncode:
            raise AssertionError(result.stderr.decode(errors="replace") +
                                 (output.read_text(encoding="utf-8")[-8000:] if output.exists() else ""))
        return json.loads(output.read_bytes())

    @staticmethod
    def target(report):
        for row in report["analysis"]["findings"]:
            finding = resolve_pointer(report, row["finding_ref"])
            if finding["cve"] == "CVE-2019-11254" and finding["component_name"] == "gopkg.in/yaml.v2":
                return row
        raise AssertionError("Expected finding is absent")

    def copied_profile(self, name):
        store = self.work / name
        shutil.copytree(ROOT / "tests/fixtures/registry", store)
        path = store / "CVE-2019-11254/2.json"
        return store, path, json.loads(path.read_bytes())

    def assert_profile_diagnostic(self, result, code, path, pointer):
        diagnostics = [item for item in result.get("diagnostics", []) if item.get("code") == code]
        self.assertTrue(diagnostics, result)
        diagnostic = next((item for item in diagnostics if item.get("pointer") == pointer), None)
        self.assertIsNotNone(diagnostic, diagnostics)
        self.assertEqual(Path(diagnostic["path"]).resolve(), path.resolve())
        self.assertTrue(diagnostic["message"])
        return diagnostic

    def test_control_source_snapshots_match_archive_manifest(self):
        manifest = json.loads((FIXTURES / "provenance.json").read_bytes())
        for item in manifest["files"]:
            self.assertEqual(hashlib.sha256((FIXTURES / item["path"]).read_bytes()).hexdigest(), item["sha256"])

    def test_three_controls_follow_predeclared_expectations(self):
        expected = json.loads((FIXTURES / "provenance.json").read_bytes())["expected_before_analysis"]
        for variant, report in self.results.items():
            with self.subTest(variant=variant):
                row = self.target(report)
                self.assertEqual(report["analysis"]["technical_result"]["status"], "COMPLETE")
                self.assertEqual(row["profile"]["revision"], 2)
                module = row["applicability"]["selected_module"]
                self.assertEqual(module["Path"], "gopkg.in/yaml.v2")
                self.assertEqual(module["Version"], "v2.2.7")
                self.assertTrue(module["Indirect"])
                self.assertFalse(row["applicability"]["version_mismatch"])
                scenario = row["scenarios"][0]
                self.assertEqual(scenario["verdict"], expected[variant]["scenario"])
                self.assertEqual(row["cve_result"]["verdict"], expected[variant]["cve"])
                self.assertEqual(len(scenario["candidates"]), 1)
                candidate = scenario["candidates"][0]
                for condition in ("called", "controlled", "shape"):
                    self.assertEqual(candidate["facts"][condition]["value"], expected[variant][condition])
                if "candidate" in expected[variant]:
                    self.assertEqual(candidate["verdict"], expected[variant]["candidate"])

    def test_review_priority_distinguishes_live_evidence_from_an_excluded_candidate(self):
        literal = self.target(self.results["literal"])
        file_input = self.target(self.results["file"])
        self.assertEqual((literal["cve_result"]["verdict"], literal["manual_review"]["priority"]), ("UNKNOWN", "normal"))
        self.assertEqual(literal["manual_review"]["confirmed"], [])
        self.assertTrue(literal["manual_review"]["questions"])
        self.assertEqual((file_input["cve_result"]["verdict"], file_input["manual_review"]["priority"]), ("UNKNOWN", "elevated"))
        review = file_input["manual_review"]
        self.assertIn("called", {c["condition_id"] for c in review["confirmed"]})
        for c in review["confirmed"]:
            self.assertTrue(resolve_pointer(self.results["file"], c["proof_ref"]))
        self.assertIn("controlled", {q.get("condition_id") for q in review["questions"]})

    def test_positive_evidence_resolves_to_same_context_and_real_sources(self):
        report = self.results["http"]
        row = self.target(report)
        candidate = row["scenarios"][0]["candidates"][0]
        self.assertEqual(candidate["joint_feasibility"], "TRUE")
        self.assertEqual(candidate["bindings"]["argument"]["index"], 0)
        self.assertIn("Unmarshal", candidate["bindings"]["call"]["symbol"])
        context = candidate["bindings"]["context"]["id"]
        for fact in candidate["facts"].values():
            self.assertEqual(fact["binding_context"], context)
            self.assertTrue(fact["evidence"])
            for evidence in fact["evidence"]:
                path = Path(evidence["file"])
                self.assertTrue(path.is_file(), path)
                data = path.read_bytes()
                self.assertGreaterEqual(evidence["line"], 1)
                self.assertLessEqual(evidence["line"], len(data.splitlines()))
                if evidence.get("sha256"):
                    self.assertEqual(hashlib.sha256(data).hexdigest(), evidence["sha256"])
        original = json.loads(REPORT.read_bytes())
        for name in ("vulnerability", "component", "affect"):
            self.assertIsInstance(resolve_pointer(original, row["source_refs"][name]), dict)

    def test_repeated_run_is_byte_reproducible(self):
        self.invoke(FIXTURES / "http", "http-repeat.json")
        assert_repeated_analysis(self, (self.work / "http.json").read_bytes(), (self.work / "http-repeat.json").read_bytes())

    def test_input_length_guard_cannot_be_mistaken_for_shape_proof(self):
        project = self.work / "limited"
        shutil.copytree(FIXTURES / "http", project)
        path = project / "main.go"
        source = path.read_text(encoding="utf-8")
        source = source.replace("result, err := yaml.YAMLToJSON(raw)",
                                'if len(raw) > 32 { http.Error(w, "too long", 400); return }\n'
                                '\t\tresult, err := yaml.YAMLToJSON(raw)')
        path.write_text(source, encoding="utf-8")
        row = self.target(self.invoke(project, "limited.json"))
        self.assertEqual(row["cve_result"]["verdict"], "UNKNOWN")
        self.assertFalse(any(c["facts"]["shape"]["value"] == "TRUE" for s in row["scenarios"] for c in s["candidates"]))

    def test_build_version_overrides_stale_sca_version_with_diagnostic(self):
        document = json.loads(REPORT.read_bytes())
        for component in document["components"]:
            if component.get("name") == "gopkg.in/yaml.v2":
                component["version"] = "v2.0.0"
                component["purl"] = component["purl"].replace("@v2.2.7", "@v2.0.0")
        source = self.work / "stale-sca.json"
        source.write_text(json.dumps(document), encoding="utf-8")
        row = self.target(self.invoke(FIXTURES / "http", "stale-result.json", sca=source))
        self.assertEqual(row["applicability"]["sca_version"], "v2.0.0")
        self.assertEqual(row["applicability"]["selected_module"]["Version"], "v2.2.7")
        self.assertTrue(row["applicability"]["version_mismatch"])
        self.assertEqual(row["cve_result"]["verdict"], "EXPLOITATION_POSSIBLE")

    def test_hypothetical_version_range_cannot_authorize_either_verdict(self):
        for label, upper in (("outside", "v2.2.7"), ("inside", "v2.2.8")):
            with self.subTest(range_relation=label):
                store, path, profile = self.copied_profile("hypothetical-version-" + label)
                affected = profile["components"][0]["affected"]
                affected["support"]["basis"] = "hypothesis"
                affected["intervals"][0]["upper"] = {"value": upper, "inclusive": False}
                path.write_text(json.dumps(profile), encoding="utf-8")
                report = self.invoke(FIXTURES / "http", "hypothetical-version-" + label + ".json",
                                     profiles=store)
                row = self.target(report)
                self.assertEqual(report["analysis"]["technical_result"]["status"], "COMPLETE")
                self.assertEqual(row["profile"]["status"], "selected")
                self.assertEqual(row["applicability"]["selected_module"]["Version"], "v2.2.7")
                self.assertEqual(row["applicability"]["value"], "UNKNOWN")
                self.assertEqual(row["cve_result"]["verdict"], "UNKNOWN")
                self.assert_profile_diagnostic(row["applicability"], "profile_hypothesis", path,
                                               "/components/0/affected/support/basis")
                candidate = row["scenarios"][0]["candidates"][0]
                self.assertEqual(candidate["verdict"], "UNKNOWN")
                for condition in ("called", "controlled", "shape"):
                    self.assertEqual(candidate["facts"][condition]["value"], "TRUE")

    def test_hypothetical_required_shape_preserves_independent_positive_facts(self):
        store, path, profile = self.copied_profile("hypothetical-shape")
        conditions = profile["scenarios"][0]["conditions"]
        shape_index = next(i for i, condition in enumerate(conditions) if condition["id"] == "shape")
        conditions[shape_index]["support"]["basis"] = "hypothesis"
        path.write_text(json.dumps(profile), encoding="utf-8")
        report = self.invoke(FIXTURES / "http", "hypothetical-shape.json", profiles=store)
        row = self.target(report)
        self.assertEqual(report["analysis"]["technical_result"]["status"], "COMPLETE")
        self.assertEqual(row["profile"]["status"], "selected")
        self.assertEqual(row["applicability"]["value"], "TRUE")
        candidate = row["scenarios"][0]["candidates"][0]
        self.assertEqual(candidate["facts"]["called"]["value"], "TRUE")
        self.assertEqual(candidate["facts"]["controlled"]["value"], "TRUE")
        self.assertEqual(candidate["facts"]["shape"]["value"], "UNKNOWN")
        self.assertEqual(candidate["verdict"], "UNKNOWN")
        self.assertEqual(row["scenarios"][0]["verdict"], "UNKNOWN")
        self.assertEqual(row["cve_result"]["verdict"], "UNKNOWN")
        self.assert_profile_diagnostic(candidate["facts"]["shape"], "profile_hypothesis", path,
                                       f"/scenarios/0/conditions/{shape_index}/support/basis")

    def test_fixed_release_inside_affected_range_retains_conflict_pointers(self):
        store, path, profile = self.copied_profile("contradictory-fixed-release")
        profile["components"][0]["affected"]["intervals"][0]["upper"] = {
            "value": "v2.2.8", "inclusive": True}
        path.write_text(json.dumps(profile), encoding="utf-8")
        report = self.invoke(FIXTURES / "fixed", "contradictory-fixed-release.json", profiles=store)
        row = self.target(report)
        self.assertEqual(report["analysis"]["technical_result"]["status"], "COMPLETE")
        self.assertEqual(row["profile"]["status"], "selected")
        self.assertEqual(row["applicability"]["selected_module"]["Version"], "v2.2.8")
        self.assertEqual(row["applicability"]["value"], "UNKNOWN")
        self.assertEqual(row["cve_result"]["verdict"], "UNKNOWN")
        diagnostic = self.assert_profile_diagnostic(
            row["applicability"], "fixed_release_affected", path,
            "/components/0/affected/fixed_releases/0")
        self.assertEqual(diagnostic["release"], "v2.2.8")
        self.assertEqual(diagnostic["interval_index"], 0)
        self.assertEqual(diagnostic["interval_pointer"], "/components/0/affected/intervals/0")
        self.assertEqual(resolve_pointer(profile, diagnostic["pointer"]), "v2.2.8")
        self.assertEqual(resolve_pointer(profile, diagnostic["interval_pointer"])["upper"],
                         {"value": "v2.2.8", "inclusive": True})

    def test_line_directive_keeps_physical_evidence_locations_and_hashes(self):
        project = self.work / "line-directive"
        shutil.copytree(FIXTURES / "http", project)
        path = project / "main.go"
        source = path.read_text(encoding="utf-8")
        call = "\t\tresult, err := yaml.YAMLToJSON(raw)"
        self.assertEqual(source.count(call), 1)
        source = source.replace(call, "//line missing-generated-input.go:500\n" + call)
        path.write_text(source, encoding="utf-8")
        physical_line = next(i for i, line in enumerate(source.splitlines(), 1) if call in line)
        self.assertFalse((project / "missing-generated-input.go").exists())
        report = self.invoke(project, "line-directive.json")
        row = self.target(report)
        self.assertEqual(report["analysis"]["technical_result"]["status"], "COMPLETE")
        self.assertEqual(row["cve_result"]["verdict"], "EXPLOITATION_POSSIBLE")
        candidate = row["scenarios"][0]["candidates"][0]
        for condition in ("called", "controlled", "shape"):
            self.assertEqual(candidate["facts"][condition]["value"], "TRUE")

        def evidence_records(value):
            if isinstance(value, dict):
                if {"file", "line"}.issubset(value):
                    yield value
                for item in value.values():
                    yield from evidence_records(item)
            elif isinstance(value, list):
                for item in value:
                    yield from evidence_records(item)

        evidence = list(evidence_records(candidate))
        self.assertTrue(evidence)
        self.assertTrue(any(Path(item["file"]).resolve() == path.resolve() and
                            item["line"] == physical_line for item in evidence))
        for item in evidence:
            with self.subTest(file=item["file"], line=item["line"]):
                self.assertNotIn("missing-generated-input.go", item["file"])
                location = Path(item["file"])
                self.assertTrue(location.is_file(), item)
                data = location.read_bytes()
                self.assertEqual(item["sha256"], hashlib.sha256(data).hexdigest())
                self.assertGreaterEqual(item["line"], 1)
                self.assertLessEqual(item["line"], len(data.splitlines()))

    def test_profile_symbol_is_not_hardcoded(self):
        store = self.work / "profiles"
        shutil.copytree(ROOT / "tests/fixtures/registry", store)
        path = store / "CVE-2019-11254/2.json"
        profile = json.loads(path.read_bytes())
        profile["scenarios"][0]["bindings"][0]["selector"]["names"] = ["UnmarshalStrict"]
        path.write_text(json.dumps(profile), encoding="utf-8")
        row = self.target(self.invoke(FIXTURES / "http", "other-symbol.json", profiles=store))
        self.assertEqual(row["cve_result"]["verdict"], "UNKNOWN")

    def test_version_exclusion_requires_actual_fixed_build_version(self):
        row = self.target(self.invoke(FIXTURES / "fixed", "fixed-version.json"))
        self.assertEqual(row["applicability"]["selected_module"]["Version"], "v2.2.8")
        self.assertEqual(row["applicability"]["sca_version"], "v2.2.7")
        self.assertTrue(row["applicability"]["version_mismatch"])
        self.assertEqual(row["applicability"]["value"], "FALSE")
        self.assertEqual(row["cve_result"]["verdict"], "EXCLUDED")
        self.assertEqual(row["cve_result"]["reason_code"], "version_not_affected")
        self.assertEqual(row["manual_review"], {"priority": "not_required", "confirmed": [], "questions": []})

    def test_version_applicability_is_independent_of_scenario_support_and_order(self):
        store = self.work / "mixed-profiles"
        shutil.copytree(ROOT / "tests/fixtures/registry", store)
        path = store / "CVE-2019-11254/2.json"
        profile = json.loads(path.read_bytes())
        supported = profile["scenarios"][0]
        unsupported = copy.deepcopy(supported)
        unsupported["id"] = "unsupported_multiple_symbols"
        unsupported["bindings"][0]["selector"]["names"] = ["Unmarshal", "UnmarshalStrict"]
        for i, scenarios in enumerate(([supported, unsupported], [unsupported, supported])):
            profile["scenarios"] = scenarios
            path.write_text(json.dumps(profile), encoding="utf-8")
            row = self.target(self.invoke(FIXTURES / "http", f"mixed-{i}.json", profiles=store))
            self.assertEqual(row["applicability"]["value"], "TRUE")
            self.assertEqual(row["cve_result"]["verdict"], "EXPLOITATION_POSSIBLE")
        profile["scenarios"] = [unsupported]
        path.write_text(json.dumps(profile), encoding="utf-8")
        row = self.target(self.invoke(FIXTURES / "fixed", "unsupported-fixed.json", profiles=store))
        self.assertEqual(row["applicability"]["value"], "FALSE")
        self.assertEqual(row["cve_result"]["verdict"], "EXCLUDED")


if __name__ == "__main__":
    unittest.main()
