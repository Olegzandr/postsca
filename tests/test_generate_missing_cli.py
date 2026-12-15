"""Exercise the SCA entry points and the boundary between registration and analysis."""
from pathlib import Path
import json
import shutil
import sys
import tempfile
import unittest
from unittest.mock import patch

from postsca.__main__ import main
from postsca.admission_validation import validate_admission
from postsca import go_profile_sources
from postsca.profile_store import ProfileStore


ROOT = Path(__file__).resolve().parents[1]
MODULE = "gopkg.in/yaml.v2"
CVE = "CVE-2019-11254"
GHSA = "GHSA-wxc4-f4m6-wwqv"
GO_ALIAS = "GO-2020-0036"
OTHER = "CVE-2099-4001"


class GenerateMissingCLITests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        self.store = self.root / "profiles"
        self.store.mkdir()
        self.index = self.store / "index.json"
        self.index.write_text('{"store_version":1,"active":[]}', encoding="utf-8")
        self.source = self.root / "report.cdx.json"
        self.out = self.root / "result.json"

    def write_sca(self, *records):
        document = {
            "bomFormat": "CycloneDX", "specVersion": "1.6",
            "components": [{"bom-ref": "mod", "name": MODULE, "purl": f"pkg:golang/{MODULE}@v2.2.7"}],
            "vulnerabilities": [{"id": advisory, "references": [{"id": alias} for alias in aliases],
                                 "affects": [{"ref": "mod"}]} for advisory, aliases in records],
        }
        self.source.write_text(json.dumps(document), encoding="utf-8")

    def invoke(self, command, *flags, expected_exit=0):
        args = ["postsca", command, "--sca-format", "cyclonedx-json", "--sca", str(self.source),
                "--profiles", str(self.store), "--out", str(self.out), *flags]
        if command == "analyze":
            args.extend(("--project", str(ROOT / "tests/fixtures/yaml/literal")))
        with patch.object(sys, "argv", args):
            self.assertEqual(main(), expected_exit)
        return json.loads(self.out.read_bytes()) if expected_exit == 0 else None

    def install_sample(self):
        self.index.write_bytes((ROOT / "tests/fixtures/registry/index.json").read_bytes())
        for name in ("CVE-2019-11254", "CVE-2021-42576"):
            shutil.copytree(ROOT / "tests/fixtures/registry" / name, self.store / name)

    def test_official_rejection_creates_an_exclusion_only_profile(self):
        self.write_sca((OTHER, []))
        package = self.root / "sources"
        go_profile_sources._go_index.cache_clear()
        self.addCleanup(go_profile_sources._go_index.cache_clear)

        def fetch(url):
            if url == go_profile_sources.CVE_API + OTHER:
                return json.dumps({
                    "cveMetadata": {"cveId": OTHER, "state": "REJECTED"},
                    "containers": {"cna": {"rejectedReasons": [{"lang": "en", "value": "Duplicate assignment"}]}},
                }).encode()
            if url == go_profile_sources.GO_INDEX or url.startswith(go_profile_sources.GHSA_API.rstrip("/") + "?"):
                return b"[]"
            raise AssertionError(f"Unexpected source URL: {url}")

        with patch.object(go_profile_sources, "_fetch", side_effect=fetch):
            go_profile_sources.collect_sources(OTHER, MODULE, [], package)
        missing_go = str(self.root / "missing-go")
        with patch("postsca.go_profile_generation.call_model") as model:
            report = self.invoke("analyze", "--generate-missing", "--source-package", str(package), "--go", missing_go)
        model.assert_not_called()
        attempt, = report["profile_generation"]["pairs"]
        self.assertEqual(attempt["status"], "admitted", attempt)
        row, = report["analysis"]["findings"]
        self.assertEqual(report["analysis"]["technical_result"]["status"], "COMPLETE")
        self.assertEqual(row["cve_result"]["verdict"], "EXCLUDED")
        self.assertEqual(row["cve_result"]["reason_code"], "cve_rejected")
        self.assertEqual(row["scenarios"], [])
        self.assertEqual(row["manual_review"]["priority"], "not_required")
        self.assertIsNone(report["analysis"]["build"])

        store = ProfileStore(self.store)
        document = store.selected_document(row["profile"])
        self.assertEqual(document["vulnerability"]["status"], "REJECTED")
        self.assertEqual(document["scenarios"], [])
        self.assertEqual(store.match({"vulnerability_id": GHSA, "aliases": [OTHER],
                                     "component_name": MODULE, "ecosystem": "Go"})["status"], "not_found")
        work = Path(attempt["pipeline"]["work"])
        self.assertEqual(validate_admission(work)["decision_owner"], "official_cve")
        official_record = work / "sources/official-cve.json"
        official_record.write_bytes(official_record.read_bytes().replace(b"REJECTED", b"PUBLISHED"))
        with self.assertRaisesRegex(ValueError, "record does not match"):
            validate_admission(work)

        self.write_sca((OTHER, []), (CVE, []))
        self.invoke("analyze", "--go", missing_go, expected_exit=2)
        partial = json.loads(self.out.read_bytes())
        self.assertEqual([item["cve_result"]["verdict"] for item in partial["analysis"]["findings"]],
                         ["EXCLUDED", "UNKNOWN"])

    def test_existing_profile_and_its_alias_use_registry_only(self):
        self.install_sample()
        yaml_profile = json.loads((self.store / "CVE-2019-11254/2.json").read_bytes())
        alias = yaml_profile["vulnerability"]["aliases"][0]
        self.write_sca((alias, []), (CVE, []))
        with (patch("postsca.go_profile_generation.generate_missing_pair") as generate,
              patch("postsca.go_profile_generation.resolve_cve_aliases") as resolve):
            report = self.invoke("generate-missing")
        generate.assert_not_called()
        resolve.assert_not_called()
        self.assertEqual([r["profile"]["status"] for r in report["findings"]], ["selected", "selected"])
        pair, = report["profile_generation"]["pairs"]
        self.assertEqual((pair["cve"], pair["finding_indices"]), (CVE, [0, 1]))
        self.assertFalse((self.root / "profile-generation").exists())

    def test_sca_and_database_aliases_generate_once_and_refresh_for_analyze(self):
        self.write_sca((CVE.lower(), [GHSA]), (GHSA, []), (GO_ALIAS, []), (OTHER, []))
        def generate(**args):
            if args["cve"] == OTHER:
                return {"status": "draft_only", "reason": "Fixture review found an unsupported claim"}
            self.install_sample()
            return {"status": "admitted", "reason": "Fixture revision is registered"}

        def inspect_analyze(report, store, **_kwargs):
            self.assertEqual([r["profile"]["status"] for r in report["findings"]],
                             ["selected", "selected", "selected", "draft_only"])
            self.assertEqual(store.selected_document(report["findings"][0]["profile"])["vulnerability"]["id"], CVE)
            return True

        with (patch("postsca.go_profile_generation.generate_missing_pair", side_effect=generate) as generated,
              patch("postsca.go_profile_generation.resolve_cve_aliases", return_value=[CVE]) as resolve,
              patch("postsca.analyze.analyze", side_effect=inspect_analyze)):
            report = self.invoke("analyze", "--generate-missing")
        self.assertEqual([call.kwargs["cve"] for call in generated.call_args_list], [CVE, OTHER])
        self.assertEqual(set(generated.call_args_list[0].kwargs["aliases"]), {GO_ALIAS, GHSA.upper()})
        resolve.assert_called_once_with(GO_ALIAS, MODULE, source_package=None)
        self.assertEqual([r["cve"] for r in report["findings"]], [CVE, CVE, CVE, OTHER])

    def test_draft_and_collection_failure_are_scoped_to_their_finding(self):
        self.write_sca((OTHER, []), (CVE, []))
        def generate(**args):
            if args["cve"] == OTHER:
                raise OSError("offline source missing")
            return {"status": "draft_only", "reason": "required condition unverified"}

        with (patch("postsca.go_profile_generation.generate_missing_pair", side_effect=generate),
              patch("postsca.analyze.GoRunner") as runner):
            self.stub_inventory(runner)
            report = self.invoke("analyze", "--generate-missing")
        self.assertEqual(report["analysis"]["technical_result"]["status"], "COMPLETE")
        results = [row["cve_result"] for row in report["analysis"]["findings"]]
        self.assertEqual([(r["verdict"], r["reason_code"], r["reason"]) for r in results],
                         [("UNKNOWN", "draft_only", "offline source missing"),
                          ("UNKNOWN", "draft_only", "required condition unverified")])
        self.assertEqual(json.loads(self.index.read_bytes())["active"], [])

    def test_registry_commit_survives_a_later_audit_write_failure(self):
        self.write_sca((CVE, []))
        def register_then_fail(**_kwargs):
            self.install_sample()
            raise OSError("could not write final receipt")
        with patch("postsca.go_profile_generation.generate_missing_pair", side_effect=register_then_fail):
            report = self.invoke("generate-missing")
        pair, = report["profile_generation"]["pairs"]
        self.assertEqual(pair["status"], "selected")
        self.assertIn("final receipt", pair["attempt_reason"])
        self.assertEqual(report["findings"][0]["profile"]["status"], "selected")

    def test_output_entry_in_registry_cannot_follow_a_link_for_the_path_check(self):
        self.write_sca((CVE, []))
        self.out = self.index
        original = self.index.read_bytes()
        # Simulate a final symlink on systems that do not grant symlink privileges.
        real_resolve = Path.resolve
        def resolve(path, *args, **kwargs):
            if path == self.index:
                return self.root / "elsewhere.json"
            return real_resolve(path, *args, **kwargs)
        with (patch.object(Path, "resolve", resolve), patch("sys.stderr"),
              patch("postsca.go_profile_generation.generate_missing_pair") as generate):
            self.invoke("generate-missing", expected_exit=2)
        generate.assert_not_called()
        self.assertEqual(self.index.read_bytes(), original)

    def test_corrected_draft_is_only_submitted_for_matching_sca_pair(self):
        self.write_sca((CVE, []), (OTHER, []))
        draft = self.root / "fixed.json"
        raw = (ROOT / "tests/fixtures/registry/CVE-2019-11254/2.json").read_bytes() + b"\r\n"
        draft.write_bytes(raw)
        result = {"status": "draft_only", "reason": "unverified"}
        with patch("postsca.go_profile_generation.generate_missing_pair", return_value=result) as generate:
            self.invoke("generate-missing", "--draft", str(draft))
        self.assertEqual([c.kwargs["cve"] for c in generate.call_args_list], [CVE, OTHER])
        self.assertEqual(generate.call_args_list[0].kwargs["draft"], raw)
        self.assertNotIn("draft", generate.call_args_list[1].kwargs)
        history = self.root / "generation-report.json"
        history.write_text(json.dumps({"profile": json.loads(raw), "unresolved": ["Question"], "conflicts": []}),
                           encoding="utf-8")
        with patch("postsca.go_profile_generation.generate_missing_pair", return_value=result) as generate:
            self.invoke("generate-missing", "--draft", str(draft), "--draft-report", str(history))
        self.assertEqual(generate.call_args_list[0].kwargs["draft_report"], history.read_bytes())
        self.assertNotIn("draft_report", generate.call_args_list[1].kwargs)
        self.write_sca((OTHER, []))
        with (patch("postsca.go_profile_generation.generate_missing_pair") as generate,
              patch("sys.stderr")):
            self.invoke("generate-missing", "--draft-report", str(history), expected_exit=2)
            self.invoke("generate-missing", "--draft", str(draft), expected_exit=2)
            self.out = draft
            self.invoke("generate-missing", "--draft", str(draft), expected_exit=2)
        generate.assert_not_called()
        self.assertEqual(draft.read_bytes(), raw)

    @staticmethod
    def stub_inventory(runner):
        instance = runner.return_value
        instance.config = {}
        instance.commands = []
        instance.build_helper.return_value = {}
        instance.inventory.return_value = {"run_status": "OK", "modules": []}
        instance.verify_modules.return_value = "all modules verified"

    def test_default_analyze_never_calls_collector_or_models(self):
        self.write_sca((CVE, []), (GO_ALIAS, []))
        with (patch("postsca.go_profile_generation.generate_missing_pair") as generate,
              patch("postsca.go_profile_generation.resolve_cve_aliases") as resolve,
              patch("postsca.go_profile_sources.collect_sources") as collect,
              patch("postsca.go_profile_generation.call_model") as model,
              patch("postsca.analyze.GoRunner") as runner):
            self.stub_inventory(runner)
            report = self.invoke("analyze")
        for collaborator in (generate, resolve, collect, model):
            collaborator.assert_not_called()
        self.assertNotIn("profile_generation", report)
        self.assertEqual([r["cve_result"]["reason_code"] for r in report["analysis"]["findings"]],
                         ["not_found", "not_found"])
