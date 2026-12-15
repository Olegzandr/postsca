import copy
import errno
import hashlib
import json
import os
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from tests.test_prepare import resolve_pointer


ROOT = Path(__file__).resolve().parents[1]
REPORT = ROOT / "tests/fixtures/sca-evidence/trivy-yaml-http.cdx.json"
PROFILE = ROOT / "tests/fixtures/registry/CVE-2019-11254/2.json"


class ProfileStoreTests(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory(prefix=".profiles-test-", dir=ROOT)
        self.addCleanup(directory.cleanup)
        self.directory = Path(directory.name)
        self.store = self.directory / "profiles"
        shutil.copytree(ROOT / "tests/fixtures/registry", self.store)
        self.output = self.directory / "prepared.json"
        self.profile = json.loads(PROFILE.read_bytes())
        self.index = json.loads((self.store / "index.json").read_bytes())
        self.active_path = self.store / self.index["active"][0]["path"]

    @staticmethod
    def write_json(path, document):
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(json.dumps(document, ensure_ascii=False), encoding="utf-8")
        return path

    def write_report(self, document):
        return self.write_json(self.directory / "report.json", document)

    def add_independent_profile_and_finding(self):
        other = copy.deepcopy(self.profile)
        other["profile_id"] = "cve-2020-27813:test"
        other["vulnerability"]["id"] = "CVE-2020-27813"
        other_path = self.write_json(self.store / "other/2.json", other)
        self.index["active"].append({
            **self.index["active"][0], "cve": "CVE-2020-27813",
            "profile_id": other["profile_id"], "path": "other/2.json",
        })
        self.write_json(self.store / "index.json", self.index)
        report = json.loads(REPORT.read_bytes())
        other_vulnerability = copy.deepcopy(report["vulnerabilities"][0])
        other_vulnerability["id"] = "CVE-2020-27813"
        other_vulnerability.pop("references", None)
        report["vulnerabilities"].append(other_vulnerability)
        return other_path, self.write_report(report)

    def invoke(self, source=REPORT, profiles=True):
        command = [sys.executable, "-m", "postsca", "prepare", "--sca-format",
                   "cyclonedx-json", "--sca", str(source), "--out", str(self.output)]
        if profiles is not False:
            command.extend(["--profiles", str(self.store if profiles is True else profiles)])
        return subprocess.run(command, cwd=ROOT, capture_output=True, timeout=30)

    def prepare(self, source=REPORT, profiles=True):
        result = self.invoke(source, profiles)
        self.assertEqual(result.returncode, 0, result.stderr.decode(errors="replace"))
        return json.loads(self.output.read_bytes())

    def assert_status(self, finding, status):
        selection = finding["profile"]
        self.assertEqual(selection["status"], status, selection)
        self.assertIsInstance(selection["reason"], str)
        self.assertTrue(selection["reason"].strip())
        if status != "selected":
            self.assertNotIn("profile_id", selection)
            self.assertNotIn("revision", selection)
        return selection

    def assert_selected(self, finding, path=None):
        selection = self.assert_status(finding, "selected")
        path = path or self.active_path
        document = json.loads(path.read_bytes())
        for field in ("profile_id", "revision", "schema_version", "catalog_version"):
            self.assertEqual(selection[field], document[field])
        self.assertEqual(Path(selection["path"]).resolve(), path.resolve())
        self.assertEqual(selection["sha256"], hashlib.sha256(path.read_bytes()).hexdigest())
        return selection

    def assert_diagnostics(self, diagnostics, path=None, pointer=None):
        self.assertTrue(diagnostics)
        for diagnostic in diagnostics:
            for field in ("path", "code", "pointer", "message"):
                self.assertIsInstance(diagnostic[field], str)
            self.assertTrue(diagnostic["path"])
            self.assertTrue(diagnostic["code"])
            self.assertTrue(diagnostic["message"])
            self.assertTrue(diagnostic["pointer"] == "" or diagnostic["pointer"].startswith("/"))
        if path is not None:
            self.assertTrue(any(Path(item["path"]).resolve() == path.resolve() for item in diagnostics))
        if pointer is not None:
            self.assertTrue(any(item["pointer"].startswith(pointer) for item in diagnostics), diagnostics)

    def test_selection_preserves_normalized_report_and_is_deterministic(self):
        baseline = self.prepare(profiles=False)
        self.assertNotIn("profile_store", baseline)
        self.assertTrue(all("profile" not in item for item in baseline["findings"]))
        enriched = self.prepare()
        first_bytes = self.output.read_bytes()
        self.assert_selected(enriched["findings"][0])
        self.assertEqual(Path(enriched["profile_store"]["path"]).resolve(), self.store.resolve())
        self.assertEqual(enriched["profile_store"]["diagnostics"], [])
        stripped = copy.deepcopy(enriched)
        del stripped["profile_store"]
        for finding in stripped["findings"]:
            del finding["profile"]
        self.assertEqual(stripped, baseline)
        original = json.loads(REPORT.read_bytes())
        for finding in enriched["findings"]:
            for pointer in finding["source_refs"].values():
                self.assertIsInstance(resolve_pointer(original, pointer), dict)
            affect = resolve_pointer(original, finding["source_refs"]["affect"])
            self.assertEqual(finding["affected_versions"], affect["versions"])
        self.prepare()
        self.assertEqual(self.output.read_bytes(), first_bytes)

    def test_only_explicit_active_revision_is_selected(self):
        newer = copy.deepcopy(self.profile)
        newer["revision"] = 3
        newer_path = self.write_json(self.store / "history/nested/3.json", newer)
        self.assert_selected(self.prepare()["findings"][0])
        for revision, relative in ((1, "CVE-2019-11254/1.json"), (3, "history/nested/3.json")):
            with self.subTest(revision=revision):
                self.index["active"][0].update(revision=revision, path=relative)
                self.write_json(self.store / "index.json", self.index)
                self.assert_selected(self.prepare()["findings"][0], self.store / relative)
        self.assertTrue(newer_path.exists())
        self.index["active"] = []
        self.write_json(self.store / "index.json", self.index)
        self.assert_status(self.prepare()["findings"][0], "not_found")

    def test_trivy_and_grype_select_the_same_revision_and_keep_original_versions(self):
        selected = []
        for source in (REPORT, ROOT / "tests/fixtures/sca-evidence/grype-yaml-http.by-cve.cdx.json"):
            with self.subTest(source=source.name):
                finding, = self.prepare(source)["findings"]
                selection = self.assert_selected(finding)
                selected.append({field: selection[field] for field in
                                 ("profile_id", "revision", "path", "sha256")})
                original = json.loads(source.read_bytes())
                component = resolve_pointer(original, finding["source_refs"]["component"])
                self.assertEqual(finding["version"], component["version"])
                self.assertEqual(finding["version"], "v2.2.7")
        self.assertEqual(selected[0], selected[1])

    def test_profile_key_uses_exact_cve_ecosystem_and_component(self):
        for field in ("cve", "ecosystem", "component"):
            with self.subTest(field=field):
                report = json.loads(REPORT.read_bytes())
                component = next(item for item in report["components"] if item.get("name") == "gopkg.in/yaml.v2")
                if field == "cve":
                    report["vulnerabilities"][0]["id"] = "CVE-2020-27813"
                    report["vulnerabilities"][0].pop("references", None)
                elif field == "ecosystem":
                    component["purl"] = "pkg:maven/gopkg.in/yaml.v2@v2.2.7"
                else:
                    component["name"] = "gopkg.in/yaml.v2/v2"
                    component["purl"] = "pkg:golang/gopkg.in/yaml.v2/v2@v2.2.7"
                finding, = self.prepare(self.write_report(report))["findings"]
                self.assert_status(finding, "not_found")
                self.assertEqual(finding["diagnostics"], [])

    def test_optional_profile_purl_and_finding_version_do_not_block_selection(self):
        del self.profile["components"][0]["purl"]
        self.write_json(self.active_path, self.profile)
        for label in ("missing_version", "conflicting_version", "outside_affected_range"):
            with self.subTest(case=label):
                report = json.loads(REPORT.read_bytes())
                component = next(item for item in report["components"] if item.get("name") == "gopkg.in/yaml.v2")
                affect = report["vulnerabilities"][0]["affects"][0]
                if label == "missing_version":
                    component.pop("version")
                    component["purl"] = "pkg:golang/gopkg.in/yaml.v2"
                    affect.pop("versions")
                else:
                    component["purl"] = "pkg:golang/gopkg.in/yaml.v2@v9.0.0"
                    if label == "outside_affected_range":
                        component["version"] = "v9.0.0"
                finding, = self.prepare(self.write_report(report))["findings"]
                self.assert_selected(finding)
                if label == "missing_version":
                    self.assertIsNone(finding["version"])
                    self.assertIsNone(finding["affected_versions"])
                elif label == "conflicting_version":
                    self.assertEqual(finding["version"], "v2.2.7")
                    self.assertIn("conflicting_version", {item["code"] for item in finding["diagnostics"]})
                else:
                    self.assertEqual(finding["version"], "v9.0.0")

    def test_conflicting_profile_purl_invalidates_the_active_revision(self):
        self.profile["components"][0]["purl"] = "pkg:golang/gopkg.in/yaml.v3"
        self.write_json(self.active_path, self.profile)
        prepared = self.prepare()
        selection = self.assert_status(prepared["findings"][0], "invalid_revision")
        self.assert_diagnostics(selection["diagnostics"], self.active_path)
        self.assertTrue(any(item["pointer"] == "/components/0/purl"
                            for item in selection["diagnostics"]))

    def test_equal_integer_and_decimal_revisions_are_duplicate_files(self):
        decimal = copy.deepcopy(self.profile)
        decimal["revision"] = 2.0
        decimal_path = self.write_json(self.store / "nested/decimal.json", decimal)
        expected_paths = {self.active_path.as_posix(), decimal_path.as_posix()}
        for active_path in (self.active_path, decimal_path):
            with self.subTest(active=active_path.name):
                self.index["active"][0]["path"] = active_path.relative_to(self.store).as_posix()
                self.write_json(self.store / "index.json", self.index)
                prepared = self.prepare()
                selection = self.assert_status(prepared["findings"][0], "invalid_revision")
                duplicates = [item for item in prepared["profile_store"]["diagnostics"]
                              if item["code"] == "duplicate_revision"]
                self.assertEqual({item["path"] for item in duplicates}, expected_paths)
                self.assertEqual(len(duplicates), 2)
                self.assertTrue(all(item["pointer"] == "/revision" for item in duplicates))
                self.assertTrue(any(item["code"] == "duplicate_revision"
                                    and item["path"] == active_path.as_posix()
                                    for item in selection["diagnostics"]))

    def test_integer_valued_decimal_revision_is_selected_as_an_integer(self):
        for index_revision, file_revision in ((2.0, 2), (2, 2.0)):
            with self.subTest(index=index_revision, profile=file_revision):
                self.index["active"][0]["revision"] = index_revision
                self.profile["revision"] = file_revision
                self.write_json(self.store / "index.json", self.index)
                self.write_json(self.active_path, self.profile)
                prepared = self.prepare()
                selection = self.assert_selected(prepared["findings"][0])
                self.assertEqual(selection["revision"], 2)
                self.assertIs(type(selection["revision"]), int)
                self.assertEqual(prepared["profile_store"]["diagnostics"], [])

    def test_incomplete_and_conflicting_finding_identities_are_distinct(self):
        cases = (
            ("missing_advisory_id", "incomplete_identity"),
            ("missing_ecosystem", "incomplete_identity"),
            ("unresolved_component", "incomplete_identity"),
            ("ambiguous_cve", "conflicting_identity"),
            ("ambiguous_ref", "conflicting_identity"),
            ("conflicting_name", "conflicting_identity"),
        )
        for label, status in cases:
            with self.subTest(case=label):
                report = json.loads(REPORT.read_bytes())
                component = next(item for item in report["components"] if item.get("name") == "gopkg.in/yaml.v2")
                vulnerability = report["vulnerabilities"][0]
                if label == "missing_advisory_id":
                    vulnerability["id"] = "LOCAL-1234"
                    vulnerability.pop("references", None)
                elif label == "missing_ecosystem":
                    component.pop("purl")
                elif label == "unresolved_component":
                    vulnerability["affects"][0]["ref"] = "no-such-component"
                elif label == "ambiguous_cve":
                    vulnerability["references"] = [{"id": "CVE-2020-27813", "source": {}}]
                elif label == "ambiguous_ref":
                    report["components"].append(copy.deepcopy(component))
                else:
                    component["purl"] = "pkg:golang/example.org/other@v2.2.7"
                finding, = self.prepare(self.write_report(report))["findings"]
                self.assert_status(finding, status)
                if status == "conflicting_identity":
                    self.assertIn(label, {item["code"] for item in finding["diagnostics"]})

    def test_store_or_index_errors_fail_without_replacing_output(self):
        malformed = self.directory / "malformed"
        malformed.mkdir()
        (malformed / "index.json").write_text('{"store_version":', encoding="utf-8")
        missing_index = self.directory / "missing-index"
        missing_index.mkdir()
        invalid_shape = self.directory / "invalid-shape"
        self.write_json(invalid_shape / "index.json", {"store_version": 1, "active": {}})
        unsupported = self.directory / "unsupported"
        self.write_json(unsupported / "index.json", {"store_version": 2, "active": []})
        duplicate_field = self.directory / "duplicate-field"
        duplicate_field.mkdir()
        (duplicate_field / "index.json").write_text(
            '{"store_version":1,"active":[],"active":[]}', encoding="utf-8")
        for store in (self.directory / "missing", missing_index, malformed, invalid_shape, unsupported, duplicate_field):
            with self.subTest(store=store.name):
                self.output.unlink(missing_ok=True)
                for previous in (None, b"previous valid report"):
                    if previous is not None:
                        self.output.write_bytes(previous)
                    result = self.invoke(profiles=store)
                    self.assertEqual(result.returncode, 2)
                    self.assertTrue(result.stderr.strip())
                    self.assertNotIn(b"Traceback", result.stderr)
                    if previous is None:
                        self.assertFalse(self.output.exists())
                    else:
                        self.assertEqual(self.output.read_bytes(), previous)

    def test_invalid_active_revision_does_not_block_an_independent_finding(self):
        other = copy.deepcopy(self.profile)
        other["profile_id"] = "cve-2020-27813:test"
        other["vulnerability"]["id"] = "CVE-2020-27813"
        other_path = self.write_json(self.store / "other/2.json", other)
        other_entry = {**self.index["active"][0], "cve": "CVE-2020-27813",
                       "profile_id": other["profile_id"], "path": "other/2.json"}
        report = json.loads(REPORT.read_bytes())
        other_vulnerability = copy.deepcopy(report["vulnerabilities"][0])
        other_vulnerability["id"] = "CVE-2020-27813"
        other_vulnerability.pop("references", None)
        report["vulnerabilities"].append(other_vulnerability)
        source = self.write_report(report)
        for label in ("json", "missing_file", "schema", "catalog", "missing_field", "profile_id", "revision", "key", "outside_path", "duplicate_revision"):
            with self.subTest(case=label):
                profile = copy.deepcopy(self.profile)
                index = copy.deepcopy(self.index)
                index["active"].append(other_entry)
                entry = index["active"][0]
                duplicate = self.store / "nested/duplicate.json"
                duplicate.unlink(missing_ok=True)
                if label == "missing_file":
                    entry["path"] = "CVE-2019-11254/missing.json"
                elif label == "schema":
                    profile["schema_version"] = "99.0.0"
                elif label == "catalog":
                    profile["catalog_version"] = "99.0.0"
                elif label == "missing_field":
                    del profile["components"]
                elif label == "profile_id":
                    entry["profile_id"] = "different-profile"
                elif label == "revision":
                    entry["revision"] = 99
                elif label == "key":
                    profile["components"][0]["name"] = "example.org/other"
                    profile["components"][0]["purl"] = "pkg:golang/example.org/other"
                elif label == "outside_path":
                    entry["path"] = "../outside.json"
                elif label == "duplicate_revision":
                    self.write_json(duplicate, profile)
                self.write_json(self.active_path, profile)
                if label == "json":
                    self.active_path.write_text('{"profile_id":', encoding="utf-8")
                self.write_json(self.store / "index.json", index)
                prepared = self.prepare(source)
                first, second = prepared["findings"]
                selection = self.assert_status(first, "invalid_revision")
                self.assert_diagnostics(selection["diagnostics"])
                self.assert_diagnostics(prepared["profile_store"]["diagnostics"])
                self.assert_selected(second, other_path)

    def test_invalid_profile_references_duplicate_ids_and_cycles_have_locations(self):
        cases = (
            ("source", "/coverage/support/evidence/0/source"),
            ("component", "/coverage/component_refs/0"),
            ("condition", "/scenarios/0/logic/all/0/condition"),
            ("binding", "/scenarios/0/bindings/1/selector/of"),
            ("duplicate_id", "/sources/4/id"),
            ("self_cycle", "/scenarios/0/bindings"),
            ("cycle", "/scenarios/0/bindings"),
        )
        for label, pointer in cases:
            with self.subTest(case=label):
                profile = copy.deepcopy(self.profile)
                scenario = profile["scenarios"][0]
                if label == "source":
                    profile["coverage"]["support"]["evidence"][0]["source"] = "absent"
                elif label == "component":
                    profile["coverage"]["component_refs"][0] = "absent"
                elif label == "condition":
                    scenario["logic"]["all"][0]["condition"] = "absent"
                elif label == "binding":
                    scenario["bindings"][1]["selector"]["of"] = "absent"
                elif label == "duplicate_id":
                    profile["sources"].append(copy.deepcopy(profile["sources"][0]))
                else:
                    scenario["bindings"][1]["selector"] = {
                        "kind": "member", "of": "input" if label == "self_cycle" else "another",
                        "path": ["child"],
                    }
                    if label == "cycle":
                        scenario["bindings"].append({
                            "id": "another", "kind": "value", "description": "Test cycle",
                            "selector": {"kind": "member", "of": "input", "path": ["child"]},
                        })
                self.write_json(self.active_path, profile)
                selection = self.assert_status(self.prepare()["findings"][0], "invalid_revision")
                self.assert_diagnostics(selection["diagnostics"], self.active_path, pointer)

    def test_multiple_active_entries_never_choose_the_first(self):
        original_entry = copy.deepcopy(self.index["active"][0])
        for other in (original_entry, {**original_entry, "revision": 1, "path": "CVE-2019-11254/1.json"}):
            with self.subTest(other_revision=other["revision"]):
                self.index["active"] = [original_entry, other]
                self.write_json(self.store / "index.json", self.index)
                prepared = self.prepare()
                self.assert_status(prepared["findings"][0], "active_revision_conflict")
                self.assert_diagnostics(prepared["profile_store"]["diagnostics"], self.store / "index.json")

    def test_invalid_nested_history_is_diagnosed_without_becoming_active(self):
        damaged = self.store / "history/nested/broken.json"
        damaged.parent.mkdir(parents=True)
        damaged.write_text('{"profile_id":', encoding="utf-8")
        prepared = self.prepare()
        self.assert_selected(prepared["findings"][0])
        self.assert_diagnostics(prepared["profile_store"]["diagnostics"], damaged)

    def assert_path_error_is_isolated(self, prepared, failed_path, other_path):
        first, second = prepared["findings"]
        selection = self.assert_status(first, "invalid_revision")
        for diagnostics in (selection["diagnostics"], prepared["profile_store"]["diagnostics"]):
            self.assert_diagnostics(diagnostics)
            self.assertTrue(any(item["code"] == "profile_read_error"
                                and item["path"] == failed_path.as_posix()
                                for item in diagnostics), diagnostics)
        self.assert_selected(second, other_path)

    def test_self_symlink_is_an_invalid_revision_without_blocking_other_findings(self):
        loop = self.store / "loop.json"
        try:
            os.symlink("loop.json", loop, target_is_directory=False)
        except OSError as exc:
            if os.name == "nt" and (getattr(exc, "winerror", None) == 1314
                                    or exc.errno in (errno.EPERM, errno.EACCES)):
                self.skipTest(f"Windows does not permit creating this test symlink: {exc}")
            raise
        self.addCleanup(loop.unlink, missing_ok=True)
        self.index["active"][0]["path"] = "loop.json"
        other_path, source = self.add_independent_profile_and_finding()
        self.assert_path_error_is_isolated(self.prepare(source), loop, other_path)

    def test_resolve_runtime_error_is_a_per_file_diagnostic(self):
        from postsca.profile_store import ProfileStore

        failed = self.write_json(self.store / "resolve-error.json", self.profile)
        self.index["active"][0]["path"] = failed.name
        other_path, _ = self.add_independent_profile_and_finding()
        prepared = {"findings": [
            {"cve": cve, "ecosystem": "Go", "component_name": "gopkg.in/yaml.v2",
             "diagnostics": []}
            for cve in ("CVE-2019-11254", "CVE-2020-27813")
        ]}
        original_resolve = Path.resolve
        attempted = []

        def resolve(path, *args, **kwargs):
            if path == failed:
                attempted.append(path)
                raise RuntimeError("Injected symlink loop during Path.resolve")
            return original_resolve(path, *args, **kwargs)

        with mock.patch("postsca.profile_store.Path.resolve", new=resolve):
            ProfileStore(self.store).attach(prepared)
        self.assertEqual(attempted, [failed])
        self.assert_path_error_is_isolated(prepared, failed, other_path)
        self.assertTrue(any("Injected symlink loop" in item["message"]
                            for item in prepared["profile_store"]["diagnostics"]))

    def test_output_cannot_overwrite_or_add_files_inside_the_store(self):
        before = {path.relative_to(self.store): path.read_bytes()
                  for path in self.store.rglob("*") if path.is_file()}
        for relative in ("index.json", "CVE-2019-11254/2.json", "CVE-2019-11254/1.json",
                         "CVE-2019-11254/new-report.json"):
            with self.subTest(output=relative):
                self.output = self.store / relative
                result = self.invoke()
                self.assertEqual(result.returncode, 2)
                self.assertTrue(result.stderr.strip())
                self.assertNotIn(b"Traceback", result.stderr)
                after = {path.relative_to(self.store): path.read_bytes()
                         for path in self.store.rglob("*") if path.is_file()}
                self.assertEqual(after, before)

