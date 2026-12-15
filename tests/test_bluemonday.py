"""Real bluemonday configuration checks with the complete archived CVE profile."""

import hashlib
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import unittest

from postsca.go_runner import GoRunner
from postsca.profile_validation import validate_profile
from postsca.target_context import context_identity
from tests.test_prepare import resolve_pointer


ROOT = Path(__file__).resolve().parents[1]
FIXTURES = ROOT / "tests/fixtures/bluemonday"
PROFILE = ROOT / "tests/fixtures/registry/CVE-2021-42576/1.json"
REPORT = ROOT / "tests/fixtures/sca-evidence/bluemonday-test.cdx.json"
GO = os.environ.get("POSTSCA_GO") or shutil.which("go")
if not GO and (ROOT / ".tools/go/bin/go.exe").is_file():
    GO = str(ROOT / ".tools/go/bin/go.exe")


class BluemondayFixtureTests(unittest.TestCase):
    def test_archived_profile_and_control_files_remain_intact(self):
        manifest = json.loads((FIXTURES / "provenance.json").read_bytes())
        for item in manifest["files"]:
            with self.subTest(path=item["path"]):
                self.assertEqual(hashlib.sha256((FIXTURES / item["path"]).read_bytes()).hexdigest(),
                                 item["sha256"])
        self.assertEqual(hashlib.sha256(PROFILE.read_bytes()).hexdigest(), manifest["profile"]["sha256"])
        profile = json.loads(PROFILE.read_bytes())
        self.assertEqual(validate_profile(profile), [])
        self.assertEqual(profile["schema_version"], "0.1.1")
        self.assertEqual(profile["revision"], 1)
        self.assertEqual(profile["coverage"]["mode"], "selected_scenarios")
        scenario = profile["scenarios"][0]
        required = ("called", "controlled", "shape", "elements", "to_browser", "rendered",
                    "html_context", "different_viewer", "blocked")
        self.assertEqual([condition["id"] for condition in scenario["conditions"]], list(required))
        self.assertEqual(scenario["logic"], {"all": [
            *({"condition": name} for name in required[:-1]),
            {"not": {"condition": "blocked"}},
        ]})
        document = json.loads(REPORT.read_bytes())
        properties = {item["name"]: item["value"] for item in document["metadata"]["properties"]}
        self.assertEqual(properties["postsca:fixture:kind"], "synthetic")
        self.assertIn("not output from an SCA scanner", properties["postsca:fixture:description"])


@unittest.skipUnless(GO, "Go >=1.26 is required for real bluemonday integration controls; set POSTSCA_GO")
class BluemondayIntegrationTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.directory = tempfile.TemporaryDirectory(prefix=".bluemonday-test-", dir=ROOT)
        cls.addClassCleanup(cls.directory.cleanup)
        cls.work = Path(cls.directory.name)
        cls.results = {name: cls.invoke(FIXTURES / name, name + ".json")
                       for name in ("plus", "minus")}

    @classmethod
    def invoke(cls, project, name, *, profiles=ROOT / "tests/fixtures/registry", context=None):
        output = cls.work / name
        command = [sys.executable, "-m", "postsca", "analyze", "--sca-format", "cyclonedx-json",
                   "--sca", str(REPORT), "--profiles", str(profiles), "--project", str(project),
                   "--go", str(GO), "--out", str(output)]
        if context is not None:
            command.extend(["--context", str(context)])
        result = subprocess.run(command, cwd=ROOT, capture_output=True, timeout=240)
        if result.returncode:
            raise AssertionError(result.stderr.decode(errors="replace") +
                                 (output.read_text(encoding="utf-8")[-8000:] if output.exists() else ""))
        return json.loads(output.read_bytes())

    @staticmethod
    def target(report):
        for row in report["analysis"]["findings"]:
            finding = resolve_pointer(report, row["finding_ref"])
            if (finding["cve"], finding["component_name"]) == (
                    "CVE-2021-42576", "github.com/microcosm-cc/bluemonday"):
                return row
        raise AssertionError("Expected bluemonday finding is absent")

    @staticmethod
    def source_line(path, fragment):
        matches = [i for i, line in enumerate(path.read_text(encoding="utf-8").splitlines(), 1)
                   if fragment in line]
        if len(matches) != 1:
            raise AssertionError(f"Expected one source location for {fragment!r}, got {matches}")
        return matches[0]

    def copied_project(self, name, transform, *, base="plus"):
        project = self.work / name
        shutil.copytree(FIXTURES / base, project)
        path = project / "main.go"
        path.write_text(transform(path.read_text(encoding="utf-8")), encoding="utf-8")
        return project

    def test_predeclared_configuration_results_distinguish_the_active_profile_verdicts(self):
        expected = json.loads((FIXTURES / "provenance.json").read_bytes())["expected_before_analysis"]
        profile = json.loads(PROFILE.read_bytes())
        conditions = {condition["id"] for condition in profile["scenarios"][0]["conditions"]}
        for variant, report in self.results.items():
            with self.subTest(variant=variant):
                row = self.target(report)
                self.assertEqual(report["analysis"]["technical_result"]["status"], "COMPLETE")
                self.assertEqual(row["profile"]["status"], "selected")
                self.assertEqual(row["profile"]["revision"], 1)
                self.assertEqual(row["profile"]["schema_version"], "0.1.1")
                self.assertEqual(row["applicability"]["selected_module"]["Version"], "v1.0.15")
                self.assertEqual(row["applicability"]["value"], "TRUE")
                self.assertEqual(row["cve_result"]["verdict"], "EXCLUDED" if variant == "minus" else "UNKNOWN")
                self.assertEqual(row["cve_result"]["scope"], "active_profile")
                scenario = row["scenarios"][0]
                self.assertEqual(scenario["verdict"], "EXCLUDED" if variant == "minus" else "UNKNOWN")
                self.assertFalse(scenario["search_complete"])
                self.assertFalse(scenario["states_complete"])
                self.assertEqual(len(scenario["candidates"]), 1)
                candidate = scenario["candidates"][0]
                self.assertEqual(set(candidate["facts"]), conditions)
                self.assertEqual(candidate["facts"]["elements"]["value"], expected[variant]["elements"])
                proof = candidate["facts"]["elements"]["proof"]
                self.assertEqual(proof["object_binding"], candidate["bindings"]["object"]["id"])
                self.assertEqual(proof["call_binding"], candidate["bindings"]["call"]["id"])
                self.assertEqual(proof["expected_elements"], ["select", "option", "style"])
                self.assertEqual(proof["missing_elements"],
                                 [] if variant == "plus" else ["select", "option", "style"])
                self.assertIn("p", proof["allowed_elements"])
                for condition in conditions - {"elements"}:
                    self.assertEqual(candidate["facts"][condition]["value"], "UNKNOWN", condition)
                if "candidate" in expected[variant]:
                    self.assertEqual(candidate["verdict"], expected[variant]["candidate"])

    def test_configuration_evidence_connects_receiver_creation_mutations_and_sink(self):
        for variant, report in self.results.items():
            with self.subTest(variant=variant):
                candidate = self.target(report)["scenarios"][0]["candidates"][0]
                bindings = candidate["bindings"]
                fact = candidate["facts"]["elements"]
                self.assertEqual(candidate["profile_bindings"]["policy"], bindings["object"]["id"])
                self.assertEqual(candidate["profile_bindings"]["sanitize"], bindings["call"]["id"])
                self.assertEqual(fact["binding_context"], bindings["context"]["id"])
                self.assertIn("Policy", bindings["object"]["type"])
                app = FIXTURES / variant / "main.go"
                origin = bindings["object"]["origin"]
                self.assertEqual(Path(origin["file"]).resolve(), app.resolve())
                self.assertEqual(origin["line"], self.source_line(app, "p := bluemonday.UGCPolicy()"))
                required_lines = {self.source_line(app, "p := bluemonday.UGCPolicy()"),
                                  self.source_line(app, "clean := p.Sanitize(")}
                if variant == "plus":
                    required_lines.add(self.source_line(app, 'p.AllowElements("select", "option", "style")'))
                actual_lines = set()
                for evidence in fact["evidence"]:
                    path = Path(evidence["file"])
                    self.assertTrue(path.is_file(), evidence)
                    data = path.read_bytes()
                    self.assertEqual(evidence["sha256"], hashlib.sha256(data).hexdigest())
                    self.assertGreaterEqual(evidence["line"], 1)
                    self.assertLessEqual(evidence["line"], len(data.splitlines()))
                    if path.resolve() == app.resolve():
                        actual_lines.add(evidence["line"])
                self.assertTrue(required_lines.issubset(actual_lines), fact)

    def test_two_policies_do_not_share_configuration_facts(self):
        def two_objects(source):
            source = source.replace("p := bluemonday.UGCPolicy()", "p := bluemonday.UGCPolicy()\n"
                                    "\tq := bluemonday.UGCPolicy()\n"
                                    '\tq.AllowElements("select", "option", "style")')
            return source.replace('clean := p.Sanitize(r.FormValue("body"))',
                                  'clean := p.Sanitize(r.FormValue("body"))\n'
                                  '\t\t_ = q.Sanitize("plain")')

        project = self.copied_project("two-policies", two_objects, base="minus")
        row = self.target(self.invoke(project, "two-policies.json"))
        self.assertEqual(row["cve_result"]["verdict"], "UNKNOWN")
        candidates = row["scenarios"][0]["candidates"]
        self.assertEqual(len(candidates), 2)
        path = project / "main.go"
        by_origin = {candidate["bindings"]["object"]["origin"]["line"]: candidate
                     for candidate in candidates}
        p = by_origin[self.source_line(path, "p := bluemonday.UGCPolicy()")]
        q = by_origin[self.source_line(path, "q := bluemonday.UGCPolicy()")]
        self.assertNotEqual(p["bindings"]["object"]["id"], q["bindings"]["object"]["id"])
        self.assertNotEqual(p["bindings"]["call"]["id"], q["bindings"]["call"]["id"])
        self.assertEqual(p["facts"]["elements"]["value"], "FALSE")
        self.assertEqual(q["facts"]["elements"]["value"], "TRUE")
        mutation_line = self.source_line(path, 'q.AllowElements("select", "option", "style")')
        self.assertFalse(any(Path(e["file"]).resolve() == path.resolve() and e["line"] == mutation_line
                             for e in p["facts"]["elements"]["evidence"]))

    def test_unknown_policy_states_with_and_without_context(self):
        allow = 'p.AllowElements("select", "option", "style")'
        changes = {
            "branch": lambda source: source.replace('"log"', '"log"\n\t"os"').replace(
                allow, 'if len(os.Args) > 1 { ' + allow + ' }'),
            "reassign": lambda source: source.replace(allow, allow + "\n\tp = bluemonday.UGCPolicy()"),
            "escape": lambda source: source.replace(allow, allow + "\n\tinspectPolicy(p)") +
                "\nfunc inspectPolicy(p *bluemonday.Policy) {}\n",
        }
        for name, transform in changes.items():
            with self.subTest(state=name):
                project = self.copied_project("unknown-" + name, transform)
                context = self.work / (name + "-context.json")
                identity = context_identity(GoRunner(project, go=GO))
                context.write_text(json.dumps({"protocol_version": "2.0.0", **identity, "values": []}),
                                   encoding="utf-8")
                for mode, ctx, verdict in (("context", context, "UNKNOWN"), ("repository", None, "EXCLUDED")):
                    with self.subTest(mode=mode):
                        report = self.invoke(project, f"{name}-{mode}.json", context=ctx)
                        row = self.target(report)
                        self.assertEqual(report["analysis"]["technical_result"]["status"], "COMPLETE")
                        self.assertEqual(row["cve_result"]["verdict"], verdict)
                        scenario, = row["scenarios"]
                        self.assertEqual(scenario["verdict"], verdict)
                        # The per-call collector cannot resolve these policy states in either mode.
                        candidate, = scenario["candidates"]
                        fact = candidate["facts"]["elements"]
                        self.assertEqual(fact["value"], "UNKNOWN")
                        self.assertIn({"branch": "branch", "reassign": "assign", "escape": "use"}[name],
                                      fact["reason"].lower())
                        self.assertEqual(candidate["verdict"], "UNKNOWN")
                        setting, = [r for r in scenario["condition_results"] if r["condition_id"] == "elements"]
                        if ctx is not None:
                            self.assertEqual(report["analysis"]["context"]["status"], "matched")
                            self.assertEqual(setting["value"], "UNKNOWN")
                            self.assertEqual(setting["basis"]["code"], "receiver_inventory_unresolved")
                        else:
                            self.assertEqual(setting["analyzer_response"]["status"], "UNKNOWN")
                            self.assertEqual(setting["value"], "FALSE")
                            self.assertEqual(setting["basis"]["code"], "repository_setting_unresolved")
                            self.assertEqual(setting["basis"]["reason"], "Значение не определено по коду")
                            self.assertEqual(scenario["invariant_evaluation"]["decisive_conditions"], ["elements"])

    def test_required_element_list_is_read_from_profile_and_selected_policy(self):
        store = self.work / "changed-requirements"
        shutil.copytree(ROOT / "tests/fixtures/registry", store)
        path = store / "CVE-2021-42576/1.json"
        original = json.loads(path.read_bytes())
        checks = (("minus", ["p"], "TRUE"),
                  ("plus", ["select", "option", "style", "postsca-never-allowed"], "FALSE"))
        for variant, required, expected in checks:
            with self.subTest(variant=variant, required=required):
                profile = json.loads(PROFILE.read_bytes())
                scenario = profile["scenarios"][0]
                condition = next(c for c in scenario["conditions"] if c["id"] == "elements")
                condition["parameters"]["expected"]["literal"] = required
                path.write_text(json.dumps(profile), encoding="utf-8")
                self.assertEqual(validate_profile(profile), [])
                self.assertEqual(scenario["logic"], original["scenarios"][0]["logic"])
                self.assertEqual(len(scenario["conditions"]), 9)
                report = self.invoke(FIXTURES / variant, "changed-requirements-" + variant + ".json",
                                     profiles=store)
                row = self.target(report)
                self.assertEqual(row["profile"]["status"], "selected")
                self.assertEqual(row["cve_result"]["verdict"], "EXCLUDED" if expected == "FALSE" else "UNKNOWN")
                candidate = row["scenarios"][0]["candidates"][0]
                fact = candidate["facts"]["elements"]
                self.assertEqual(fact["value"], expected)
                self.assertEqual(fact["profile_parameters"]["expected"], required)
                self.assertEqual(set(candidate["facts"]),
                                 {c["id"] for c in original["scenarios"][0]["conditions"]})


if __name__ == "__main__":
    unittest.main()
