import hashlib
import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path


ROOT = Path(__file__).resolve().parents[1]
EVIDENCE = Path("tests/fixtures/sca-evidence")


def resolve_pointer(document, pointer):
    if not pointer.startswith("/"):
        raise ValueError(f"Expected an absolute JSON Pointer, got {pointer!r}")
    value = document
    for token in pointer[1:].split("/"):
        key = token.replace("~1", "/").replace("~0", "~")
        value = value[int(key)] if isinstance(value, list) else value[key]
    return value


class PrepareTests(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory(prefix=".prepare-test-", dir=ROOT)
        self.addCleanup(directory.cleanup)
        self.directory = Path(directory.name)
        self.output = self.directory / "prepared.json"

    def invoke(self, source, sca_format="cyclonedx-json"):
        return subprocess.run(
            [sys.executable, "-m", "postsca", "prepare", "--sca-format", sca_format,
             "--sca", str(source), "--out", str(self.output)],
            cwd=ROOT, capture_output=True, timeout=30,
        )

    def prepare(self, source):
        result = self.invoke(source)
        self.assertEqual(result.returncode, 0, result.stderr.decode(errors="replace"))
        prepared = json.loads(self.output.read_bytes())
        metadata = prepared["source"]
        self.assertEqual((ROOT / metadata["path"]).resolve(), (ROOT / source).resolve())
        self.assertEqual(metadata["sha256"], hashlib.sha256((ROOT / source).read_bytes()).hexdigest())
        self.assertEqual(metadata["format"], "cyclonedx-json")
        self.assertEqual(metadata["spec_version"], "1.6")
        self.assertIsInstance(prepared["diagnostics"], list)
        return prepared

    def write_report(self, **fields):
        path = self.directory / "report.json"
        report = {"bomFormat": "CycloneDX", "specVersion": "1.6", "version": 1, **fields}
        path.write_text(json.dumps(report), encoding="utf-8")
        return path

    def assert_diagnosed(self, finding):
        self.assertTrue(finding["diagnostics"], finding)
        for diagnostic in finding["diagnostics"]:
            self.assertTrue(diagnostic["code"])

    def test_saved_reports_preserve_original_versions_and_pointers(self):
        cases = [
            (EVIDENCE / "trivy-yaml-http.cdx.json", "CVE-2019-11254", "gopkg.in/yaml.v2", "v2.2.7"),
            (EVIDENCE / "grype-yaml-http.by-cve.cdx.json", "CVE-2019-11254", "gopkg.in/yaml.v2", "v2.2.7"),
            (Path("tests/fixtures/codescoring-go.cdx.json"), "CVE-2020-27813", "github.com/gorilla/websocket", "1.4.0"),
        ]
        for source, cve, name, version in cases:
            with self.subTest(source=source):
                original = json.loads((ROOT / source).read_bytes())
                findings = self.prepare(source)["findings"]
                self.assertEqual(len(findings), 1)
                finding = findings[0]
                self.assertEqual(finding["vulnerability_id"], cve)
                self.assertEqual(finding["cve"], cve)
                self.assertEqual(finding["ecosystem"], "Go")
                self.assertEqual(finding["component_name"], name)
                self.assertEqual(finding["version"], version)
                self.assertIsInstance(finding["aliases"], list)
                pointers = finding["source_refs"]
                vulnerability = resolve_pointer(original, pointers["vulnerability"])
                affect = resolve_pointer(original, pointers["affect"])
                component = resolve_pointer(original, pointers["component"])
                self.assertEqual(vulnerability["id"], cve)
                self.assertIn(affect, vulnerability["affects"])
                self.assertEqual(finding["affected_ref"], affect["ref"])
                self.assertEqual(component["bom-ref"], affect["ref"])
                self.assertEqual(component["version"], version)
                self.assertEqual(finding["purl"], component["purl"])

    def test_osv_keeps_every_unresolved_link_and_its_aliases(self):
        source = EVIDENCE / "osv-yaml-http.cdx.json"
        original = json.loads((ROOT / source).read_bytes())
        findings = self.prepare(source)["findings"]
        self.assertEqual(len(findings), 4)
        visited = set()
        for finding in findings:
            self.assert_diagnosed(finding)
            pointers = finding["source_refs"]
            vulnerability = resolve_pointer(original, pointers["vulnerability"])
            affect = resolve_pointer(original, pointers["affect"])
            self.assertEqual(finding["vulnerability_id"], vulnerability["id"])
            self.assertEqual(finding["cve"], "CVE-2019-11254")
            aliases = {reference["id"] for reference in vulnerability["references"]}
            self.assertTrue(aliases.issubset(finding["aliases"]))
            self.assertIn(affect, vulnerability["affects"])
            self.assertEqual(finding["affected_ref"], affect["ref"])
            self.assertIsNone(pointers["component"])
            self.assertIsNone(finding["version"])
            visited.add(pointers["affect"])
        self.assertEqual(len(visited), 4)

    def test_complete_bom_ref_distinguishes_instances_and_diagnoses_duplicates(self):
        base = "pkg:golang/example.org/lib@v1.0.0"
        first = base + "?package-id=a"
        duplicate = base + "?package-id=b"
        component = {"type": "library", "name": "example.org/lib", "version": "v1.0.0", "purl": base}
        refs = [duplicate, base, first]
        source = self.write_report(
            components=[{**component, "bom-ref": ref} for ref in (duplicate, duplicate, first)],
            vulnerabilities=[{"id": "CVE-2019-11254", "affects": [{"ref": ref} for ref in refs]}],
        )
        findings = self.prepare(source)["findings"]
        self.assertCountEqual([item["affected_ref"] for item in findings], refs)
        by_ref = {item["affected_ref"]: item for item in findings}
        self.assertEqual(by_ref[first]["source_refs"]["component"], "/components/2")
        for ref in (duplicate, base):
            with self.subTest(ref=ref):
                self.assertIsNone(by_ref[ref]["source_refs"]["component"])
                self.assert_diagnosed(by_ref[ref])

    def test_ambiguous_cve_preserves_the_component_and_candidate_ids(self):
        report = json.loads((ROOT / EVIDENCE / "trivy-yaml-http.cdx.json").read_bytes())
        vulnerability = report["vulnerabilities"][0]
        vulnerability["id"] = "GHSA-wxc4-f4m6-wwqv"
        candidates = {"CVE-2019-11254", "CVE-2020-27813"}
        vulnerability["references"] = [{"id": cve, "source": {}} for cve in sorted(candidates)]
        source = self.write_report(**report)
        finding, = self.prepare(source)["findings"]
        self.assertEqual(finding["vulnerability_id"], vulnerability["id"])
        self.assertIsNone(finding["cve"])
        self.assertTrue(candidates.issubset(finding["aliases"]))
        self.assertEqual(finding["component_name"], "gopkg.in/yaml.v2")
        self.assert_diagnosed(finding)

    def test_nested_components_survive_a_damaged_sibling_and_a_service_ref_collision(self):
        source = self.write_report(
            metadata={"component": {
                "type": "application", "bom-ref": "root", "name": "app",
                "components": [{"type": "library", "bom-ref": "child", "name": "lib"}],
            }},
            components=[
                {"type": "library", "name": "damaged", "components": "expected an array"},
                {"type": "library", "name": "shared", "bom-ref": "collision"},
            ],
            services=[{"name": "service", "bom-ref": "collision"}],
            vulnerabilities=[{"id": "CVE-2019-11254", "affects": [
                {"ref": "root"}, {"ref": "collision"}, {"ref": "child"},
            ]}],
        )
        original = json.loads(source.read_bytes())
        output = self.prepare(source)
        self.assertTrue(output["diagnostics"])
        findings = output["findings"]
        self.assertCountEqual([item["affected_ref"] for item in findings], ["root", "child", "collision"])
        by_ref = {item["affected_ref"]: item for item in findings}
        for ref, path in (("root", "/metadata/component"), ("child", "/metadata/component/components/0")):
            pointer = by_ref[ref]["source_refs"]["component"]
            self.assertEqual(pointer, path)
            self.assertEqual(resolve_pointer(original, pointer)["bom-ref"], ref)
        self.assertIsNone(by_ref["collision"]["source_refs"]["component"])
        self.assert_diagnosed(by_ref["collision"])

    def test_conflicting_purl_keeps_declared_name_and_version_with_diagnostics(self):
        name = "example.org/lib"
        version = "v1.0.0"
        for purl in ("pkg:golang/example.org/other@v1.0.0", "pkg:golang/example.org/lib@v2.0.0"):
            with self.subTest(purl=purl):
                source = self.write_report(
                    components=[{
                        "type": "library", "bom-ref": "lib", "name": name, "version": version, "purl": purl,
                    }],
                    vulnerabilities=[{"id": "CVE-2019-11254", "affects": [{"ref": "lib"}]}],
                )
                finding, = self.prepare(source)["findings"]
                self.assertEqual(finding["source_refs"]["component"], "/components/0")
                self.assertEqual(finding["component_name"], name)
                self.assertEqual(finding["version"], version)
                self.assertEqual(finding["purl"], purl)
                self.assert_diagnosed(finding)

    def test_missing_version_is_filled_only_from_a_matching_purl(self):
        cases = (
            ("gopkg.in/yaml.v2", "pkg:golang/example.org/other@v9.0.0", None),
            ("gopkg.in/yaml.v2", "pkg:golang/gopkg.in/yaml.v2@v2.2.7", "v2.2.7"),
            ("library", "pkg:maven/org.other/library@9.9", None),
            ("org.other/library", "pkg:maven/org.other/library@9.9", "9.9"),
        )
        for name, purl, expected_version in cases:
            with self.subTest(name=name, purl=purl):
                source = self.write_report(
                    components=[{
                        "type": "library", "bom-ref": "yaml", "name": name, "purl": purl,
                    }],
                    vulnerabilities=[{"id": "CVE-2019-11254", "affects": [{"ref": "yaml"}]}],
                )
                finding, = self.prepare(source)["findings"]
                self.assertEqual(finding["component_name"], name)
                self.assertEqual(finding["purl"], purl)
                self.assertEqual(finding["version"], expected_version)
                codes = {diagnostic["code"] for diagnostic in finding["diagnostics"]}
                if expected_version is None:
                    self.assertIn("conflicting_name", codes)
                else:
                    self.assertNotIn("conflicting_name", codes)

    def test_affected_versions_preserves_status_ranges_and_missing_or_empty_arrays(self):
        original = (ROOT / EVIDENCE / "trivy-yaml-http.cdx.json").read_bytes()
        changed_status = json.loads(original)["vulnerabilities"][0]["affects"][0]["versions"]
        changed_status[0]["status"] = "unaffected"
        cases = (
            ("unaffected", changed_status),
            ("mixed", [
                {"range": "vers:semver/>=2.0.0|<2.2.8", "status": "affected"},
                {"version": "v2.2.8", "status": "unaffected"},
                {"range": "vers:semver/>=3.0.0", "status": "unknown"},
            ]),
            ("missing", None),
            ("empty", []),
        )
        for label, expected_versions in cases:
            with self.subTest(case=label):
                report = json.loads(original)
                affect = report["vulnerabilities"][0]["affects"][0]
                if expected_versions is None:
                    del affect["versions"]
                else:
                    affect["versions"] = expected_versions
                source = self.write_report(**report)
                finding, = self.prepare(source)["findings"]
                self.assertEqual(finding["affected_versions"], expected_versions)
                pointer = finding["source_refs"]["affect"]
                self.assertEqual(pointer, "/vulnerabilities/0/affects/0")
                self.assertEqual(resolve_pointer(report, pointer), affect)
                self.assertEqual(finding["affected_ref"], affect["ref"])

    def test_missing_affects_keeps_an_incomplete_finding(self):
        source = self.write_report(vulnerabilities=[{"id": "CVE-2019-11254"}])
        finding, = self.prepare(source)["findings"]
        self.assertEqual(finding["cve"], "CVE-2019-11254")
        self.assertIsNone(finding["affected_ref"])
        self.assertEqual(finding["source_refs"]["vulnerability"], "/vulnerabilities/0")
        self.assertIsNone(finding["source_refs"]["affect"])
        self.assertIsNone(finding["source_refs"]["component"])
        self.assert_diagnosed(finding)

    def test_empty_or_missing_vulnerabilities_leave_scan_status_unknown(self):
        for source in (EVIDENCE / "trivy-yaml-http.sbom.json", self.write_report()):
            with self.subTest(source=source):
                result = self.prepare(source)
                self.assertEqual(result["findings"], [])
                self.assertEqual(result["findings_state"], "none_reported")
                self.assertEqual(result["scan_status"], "unknown")

    def test_identical_input_produces_identical_output_bytes(self):
        source = EVIDENCE / "trivy-yaml-http.cdx.json"
        self.prepare(source)
        first_run = self.output.read_bytes()
        self.prepare(source)
        self.assertEqual(self.output.read_bytes(), first_run)

    def test_errors_keep_previous_output_and_do_not_create_a_partial_file(self):
        corrupted = self.directory / "broken.json"
        corrupted.write_text('{"bomFormat":', encoding="utf-8")
        for source, arg in (
            (corrupted, "cyclonedx-json"),
            (self.write_report(specVersion="1.5"), "cyclonedx-json"),
            (EVIDENCE / "osv-yaml-http.raw.json", "cyclonedx-json"),
            (EVIDENCE / "trivy-yaml-http.cdx.json", "sarif"),
            (self.directory / "no-such-file.json", "cyclonedx-json"),
        ):
            with self.subTest(source=source, arg=arg):
                self.output.unlink(missing_ok=True)
                for previous in (None, b"previous valid output"):
                    if previous is not None:
                        self.output.write_bytes(previous)
                    result = self.invoke(source, arg)
                    self.assertNotEqual(result.returncode, 0)
                    self.assertTrue(result.stderr.strip())
                    self.assertNotIn(b"Traceback", result.stderr)
                    if previous is None:
                        self.assertFalse(self.output.exists())
                    else:
                        self.assertEqual(self.output.read_bytes(), previous)
