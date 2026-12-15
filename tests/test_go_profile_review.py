"""Whole-revision admission of independently reviewed, source-bound drafts."""
import copy
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from postsca.admission_store import register_admission
from postsca.admission_validation import validate_admission
from postsca.go_profile_review import CURRENT_GO_PAIR
from postsca.profile_pipeline import generate_go_profile
from postsca.profile_store import ProfileStore
from postsca.profile_validation import validate_profile


FIXTURE = Path(__file__).parent / "fixtures/stage3-operation/profiles/function/1.json"
REF = {"source": "fixture", "locator": "fragment:fixture_1"}
GAP = {"branch": "/scenarios/0/logic", "fact": "The handler uses the value passed by its caller.",
       "why": "The publication identifies the handler but does not establish that it uses the value."}


class GoProfileReviewTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.store = self.root / "store"
        self.package = self.root / "sources"
        self.package.mkdir()
        self.manifest = self.package / "package-manifest.json"
        self.profile = json.loads(FIXTURE.read_bytes())
        schema, catalog = CURRENT_GO_PAIR
        self.profile.update(schema_version=schema, catalog_version=catalog,
                            **{"$schema": f"urn:vkr:cve-profile:schema:{schema}"})
        self.profile["coverage"].update(mode="complete_for_component_scope", known_gaps=[])
        self.target = {"cve": self.profile["vulnerability"]["id"], "ecosystem": "Go",
                       "component": self.profile["components"][0]["name"]}
        source, = self.profile["sources"]
        source["url"] = "https://vuln.go.dev/ID/GO-2099-0001.json"
        source["kind"] = "database"
        self.bundle = {"target": self.target, "aliases": [], "component_confirmed": True, "gaps": [],
                       "sources": [{**source, "retrieved_at": source["retrieved_on"] + "T00:00:00Z"}],
                       "fragments": [{"id": "fixture_1", "source_id": "fixture", "text": "Synthetic record."}]}
        self.manifest.write_text(json.dumps(self.bundle), encoding="utf-8")
        scenario, = self.profile["scenarios"]
        scenario["known_gaps"] = []
        for item in [self.profile["coverage"], self.profile["components"][0]["affected"],
                     scenario, *scenario["conditions"]]:
            item["support"]["evidence"] = [REF.copy()]
            item["support"]["basis"] = "stated"
        self.calls = []
        mock = patch("postsca.go_profile_sources.load_sources", return_value=self.bundle)
        mock.start()
        self.addCleanup(mock.stop)

    def run_case(self, name, change_review=None, draft=None, draft_report=None, unresolved=(),
                 raw_generation=False):
        identifier = self.target.get("id") or self.target["cve"]
        generated_profile = None

        def model(stage, instructions, context):
            nonlocal generated_profile
            self.calls.append(stage)
            self.assertTrue(instructions.strip())
            if stage == "generate":
                self.assertNotIn("profile", context)
                profile = {**self.profile, "profile_id": context["profile_id"], "revision": context["revision"]}
                if raw_generation:
                    generated_profile = json.dumps(profile, ensure_ascii=False, indent=3).encode("utf-8")
                    return b'{\r\n "unresolved": [], "profile" : ' + generated_profile + b', "conflicts": []\r\n}\r\n'
                return {"profile": profile, "unresolved": list(unresolved), "conflicts": []}
            self.assertEqual(context["profile"]["vulnerability"]["id"], identifier)
            self.assertEqual(context["profile"]["$schema"], context["profile_schema"]["$id"])
            self.assertEqual(context["profile"]["catalog_version"], context["catalog"]["version"])
            for i in range(len(self.profile["scenarios"][0]["conditions"])):
                self.assertIn(f"/scenarios/0/conditions/{i}", context["required_checks"])
            self.assertIn("/scenarios/0/logic", context["required_checks"])
            review = {k: context[k] for k in ("subject_sha256", "source_package_sha256")}
            if draft is not None:
                self.assertEqual(context["submitted_profile_utf8"].encode("utf-8"), draft)
            if raw_generation:
                self.assertEqual(context["submitted_profile_utf8"].encode("utf-8"), generated_profile)
            if draft_report is not None:
                original = json.loads(draft_report)
                self.assertEqual(context["generation"], {k: original[k] for k in ("unresolved", "conflicts")})
            review["checks"] = [{"pointer": p, "reason": "Synthetic confirmation.", "status": "passed",
                                 "evidence": [REF.copy()]} for p in context["required_checks"]]
            if change_review:
                change_review(review)
            return review
        return generate_go_profile(cve=identifier, component=self.target["component"],
                                   source_dir=self.package, work=self.root / name, profiles=self.store, model=model,
                                   draft=draft, draft_report=draft_report)

    def test_generated_response_bytes_are_preserved_through_admission(self):
        result = self.run_case("raw-generated", raw_generation=True)
        self.assertEqual(result["status"], "admitted", result)
        self.assertEqual(self.calls, ["generate", "verify"])
        work = self.root / "raw-generated" / "drafts"
        expected = json.dumps(json.loads((work / "profile.json").read_bytes()),
                              ensure_ascii=False, indent=3).encode("utf-8")
        self.assertEqual((work / "profile.json").read_bytes(), expected)
        self.assertIn(expected, (work / "generation-report.json").read_bytes())
        registration = result["registration"]["registration"]
        self.assertEqual((self.store / registration["path"]).read_bytes(), expected)

    def test_limited_coverage_requires_reviewed_boundary_and_exact_generation_issues(self):
        self.profile["coverage"].update(mode="limited_component_scope", open_areas=[{
            "id": "other_path", "component": self.profile["components"][0]["id"],
            "kind": "scenario", "missing_fact": "Whether a separate operation can have the same outcome.",
            "support": self.profile["coverage"]["support"],
        }])
        issue = "/generation/unresolved/0"
        area = "/coverage/open_areas/0"

        def assess(review, status="passed", ref=area):
            checks = {row["pointer"]: row for row in review["checks"]}
            checks[issue].update(disposition="represented_as_open_area", coverage_refs=[ref])
            checks[area]["status"] = status

        for name, status, ref in (("missing", "unverified", area), ("invented", "passed", area + "/id")):
            with self.subTest(name=name):
                result = self.run_case(name, lambda p: assess(p, status, ref), unresolved=["Alternate path"])
                self.assertEqual(result["status"], "draft_only", result)
                self.assertFalse(self.store.exists())
        result = self.run_case("limited", assess, unresolved=["Alternate path"])
        self.assertEqual(result["status"], "admitted", result)
        accepted = self.root / "limited"
        self.assertEqual(validate_admission(accepted)["recommendation"], "eligible_partial")
        report_path = accepted / "reports/verification.json"
        report = json.loads(report_path.read_bytes())
        report["checks"] = [row for row in report["checks"] if row["pointer"] != issue]
        report_path.write_text(json.dumps(report), encoding="utf-8")
        with self.assertRaisesRegex(ValueError, "omitted generation issues"):
            validate_admission(accepted)

    def test_non_scope_notes_do_not_block_complete_coverage_under_current_schema(self):
        self.profile["scenarios"][0]["known_gaps"] = ["The test does not establish downstream effects."]
        result = self.run_case("complete-with-note")
        self.assertEqual(result["status"], "admitted", result)
        self.assertEqual(result["registration"]["recommendation"], "eligible_complete")

    def test_independent_coverage_assessment_can_confirm_legacy_selected_scope(self):
        self.profile.update(schema_version="0.4.24", **{"$schema": "urn:vkr:cve-profile:schema:0.4.24"})
        self.profile.update(profile_id=f"{self.target['cve'].lower()}:go:{self.target['component']}", revision=1)
        self.profile["coverage"].update(mode="selected_scenarios", known_gaps=["No call inventory is claimed."])
        draft = json.dumps(self.profile).encode()

        def mark(review, pointer):
            row = next(row for row in review["checks"] if row["pointer"] == pointer)
            row["coverage_scope"] = "complete_for_component_scope"

        wrong = self.run_case("wrong-scope-pointer", lambda review: mark(review, "/scenarios"), draft=draft)
        self.assertEqual(wrong["status"], "draft_only", wrong)
        self.assertIn("passed legacy /coverage check", wrong["reason"])
        confirmed = self.run_case("legacy-complete", lambda review: mark(review, "/coverage"), draft=draft)
        self.assertEqual(confirmed["status"], "admitted", confirmed)
        self.assertEqual(confirmed["registration"]["recommendation"], "eligible_complete")
        work = self.root / "legacy-complete"
        report_path = work / "reports/verification.json"
        report = json.loads(report_path.read_bytes())
        report["gates"]["recommendation"] = "eligible_partial"
        report_path.write_text(json.dumps(report), encoding="utf-8")
        with self.assertRaisesRegex(ValueError, "recommendation differs"):
            validate_admission(work)

    def test_unverified_positive_sufficiency_retains_original_issue_and_gates(self):
        issue = "The publication only establishes the prerequisite, not its sufficiency."
        issue_ref = "/generation/unresolved/0"
        positive = "/scenarios/0/sufficiency"
        condition = "/scenarios/0/conditions/0"

        def check(review, pointer):
            return next(row for row in review["checks"] if row["pointer"] == pointer)

        def distinguish(review):
            check(review, positive).update(status="unverified", reason="The publication only establishes necessity.",
                                           missing_premises=[GAP.copy()])
            check(review, issue_ref).update(disposition="positive_sufficiency_only", sufficiency_refs=[positive],
                                            reason="This open question does not change the required condition.")

        earlier = self.run_case("first", lambda r: check(r, issue_ref).update(status="unverified"), unresolved=[issue])
        self.assertEqual(earlier["status"], "draft_only")
        saved = self.root / "first/drafts"
        draft = (saved / "profile.json").read_bytes()
        history = (saved / "generation-report.json").read_bytes()
        different = json.loads(history)
        different["profile"]["revision"] += 1
        mismatch = self.run_case("wrong-report", draft=draft, draft_report=json.dumps(different).encode())
        self.assertEqual(mismatch["status"], "draft_only")
        self.assertIn("different profile", mismatch["reason"])
        self.assertEqual(self.calls, ["generate", "verify"])
        for index, invalidate in enumerate((
            lambda r: check(r, positive).update(status="failed"),
            lambda r: check(r, positive).update(evidence=[]),
            lambda r: check(r, positive).pop("missing_premises"),
            lambda r: check(r, positive)["missing_premises"][0].update(branch="/scenarios/0/logic/any/99"),
            lambda r: check(r, issue_ref).update(sufficiency_refs=[condition]),
            lambda r: check(r, positive).update(status="passed"),
            lambda r: check(r, condition).update(status="unverified"),
            lambda r: check(r, "/scenarios/0/logic").update(status="unverified"),
            lambda r: check(r, "/scenarios").update(status="unverified"),
            lambda r: r["checks"].remove(check(r, issue_ref)),
        )):
            with self.subTest(index=index):
                def invalid(review):
                    distinguish(review)
                    invalidate(review)
                result = self.run_case(f"invalid-{index}", invalid, draft=draft, draft_report=history)
                self.assertEqual(result["status"], "draft_only", result)
                self.assertFalse(self.store.exists())
        result = self.run_case("reviewed", distinguish, draft=draft, draft_report=history)
        self.assertEqual(result["status"], "admitted", result)
        report = json.loads((self.root / "reviewed/reports/verification.json").read_bytes())
        self.assertEqual(report["review_protocol"], "postsca-go-scenario-review/2")
        gate, = report["gates"]["scenarios"]
        self.assertEqual(gate["gate"]["status"], "passed")
        self.assertEqual(gate["positive_sufficiency"], {k: check(report, positive)[k] for k in ("status", "reason", "evidence")})
        self.assertEqual((self.root / "reviewed/submitted-generation-report.json").read_bytes(), history)

    def use_native_target(self, identifier):
        self.target.pop("cve")
        self.target["id"] = identifier
        self.profile["vulnerability"]["id"] = identifier

    def test_only_submitted_profiles_can_reuse_the_preceding_resource_pair(self):
        for name, schema, catalog in (("cve", "0.4.0", "0.3.0"), ("cve_stated", "0.4.2", "0.3.2"),
                                      ("go", "0.4.1", "0.3.1"), ("go_stated", "0.4.2", "0.3.2"),
                                      ("go_triage", "0.4.4", "0.3.4"), ("exclusion", "0.4.5", "0.3.4"),
                                      ("previous_typed", "0.4.8", "0.3.7"), ("ssh_http", "0.4.9", "0.3.8")):
            with self.subTest(name=name):
                if name == "go":
                    self.use_native_target("GO-2099-0001")
                self.profile.update(schema_version=schema, catalog_version=catalog,
                                    **{"$schema": f"urn:vkr:cve-profile:schema:{schema}"})
                refused = self.run_case(name + "-generated")
                self.assertEqual(refused["status"], "draft_only", refused)
                self.assertIn("schema/catalog pair", refused["reason"])
                original = (self.root / (name + "-generated") / "drafts/profile.json").read_bytes()
                accepted = self.run_case(name + "-submitted", draft=original)
                self.assertEqual(accepted["status"], "admitted", accepted)
                self.assertEqual((self.root / (name + "-submitted") / "drafts/profile.json").read_bytes(), original)

    def test_release_inventory_requires_bound_checksum_and_its_own_passed_review(self):
        scenario, = self.profile["scenarios"]
        original = scenario["logic"]
        checksum = "h1:" + "A" * 43 + "="
        source = dict(self.profile["sources"][0], id="go_release", kind="documentation",
                      url="https://example.org/stage3-operation/tree/v1.0.0", revision="v1.0.0")
        self.profile["sources"].append(source)
        self.bundle["sources"].append(dict(source, retrieved_at=source["retrieved_on"] + "T00:00:00Z"))
        refs = []
        for key, value in (("go_sum", checksum), ("identifier_index", "All fixture entry points.")):
            self.bundle["fragments"].append({"id": key, "source_id": "go_release", "locator": "/" + key, "text": value})
            refs.append({"source": "go_release", "locator": "fragment:" + key})
        guard = {"component": "mod", "version": "v1.0.0", "go_sum": checksum, "entry_points": ["target"],
                 "support": {"basis": "derived", "rationale": "Complete release inventory.", "evidence": refs}}
        scenario["logic"] = {"any": [original], "exclusion_coverage": guard}
        self.manifest.write_text(json.dumps(self.bundle), encoding="utf-8")
        ptr = "/scenarios/0/logic/exclusion_coverage"
        self.assertEqual(self.run_case("good")["status"], "admitted")

        def reject(review):
            next(item for item in review["checks"] if item["pointer"] == ptr)["status"] = "unverified"

        rejected = self.run_case("unreviewed", reject)
        self.assertEqual(rejected["status"], "draft_only")
        self.assertIn(ptr, rejected["reason"])
        guard["go_sum"] = "h1:" + "B" * 42 + "A="
        mismatch = self.run_case("mismatch")
        self.assertEqual(mismatch["status"], "draft_only")
        self.assertIn("checksum", mismatch["reason"])
        self.assertEqual(self.calls.count("verify"), 2)
        guard["version"] = "v1.0.1"
        guard["entry_points"] = ["other"]
        codes = {e["code"] for e in validate_profile(self.profile)}
        self.assertTrue({"COVERAGE_ENTRY", "COVERAGE_BRANCHES", "COVERAGE_RELEASE"} <= codes, codes)

    def test_typed_prerequisite_requires_cited_source_and_independent_parameter_review(self):
        statement = "The observed exchange must use HTTP/2."
        self.bundle["fragments"][0]["text"] = statement
        scenario = self.profile["scenarios"][0]
        item = scenario["conditions"][1]
        scenario["bindings"].extend([
            {"id": "runtime", "kind": "context", "selector": {"kind": "root_context", "name": "runtime"},
             "description": "Selected runtime"},
            {"id": "exchange", "kind": "object", "selector": {"kind": "domain_object", "type": "web.http.exchange",
             "context": "runtime"}, "description": "The observed exchange"}])
        item.update(id="uses_http2", kind="domain_property", parameters={"subject": "exchange",
                    "property": "web.http.version", "operator": "eq", "expected": {"literal": "http2"}},
                    manual_question="Does this exchange use HTTP/2?")
        scenario["logic"]["all"][1] = {"condition": "uses_http2"}
        item["support"]["rationale"] = "The source specifies the required protocol."
        pointer = "/scenarios/0/conditions/1/parameters"
        item["support"]["basis"] = "stated"
        item["support"]["evidence"] = [{"source": "fixture", "locator": "fragment:unknown"}]
        invalid = self.run_case("uncited-statement")
        self.assertEqual(invalid["status"], "draft_only")
        self.assertIn("fragment", invalid["reason"])
        self.assertEqual(self.calls, ["generate"])
        item["support"]["evidence"] = [REF.copy()]

        def unverified(review):
            check = next(check for check in review["checks"] if check["pointer"] == pointer)
            check.update(status="unverified", reason="The cited wording does not establish necessity.")

        rejected = self.run_case("unsupported-necessity", unverified)
        self.assertEqual(rejected["status"], "draft_only")
        self.assertIn(pointer, rejected["reason"])
        self.assertFalse(self.store.exists())

        question = item.pop("manual_question")
        self.assertEqual(self.run_case("missing-question")["status"], "draft_only")
        item["manual_question"] = question

        def omit_question(review):
            review["checks"] = [c for c in review["checks"]
                                if c["pointer"] != "/scenarios/0/conditions/1/manual_question"]

        self.assertEqual(self.run_case("unchecked-question", omit_question)["status"], "draft_only")

        def reject_triage(review):
            check = next(c for c in review["checks"] if c["pointer"] == "/scenarios/0/triage")
            check.update(status="failed", reason="The proposed manual task does not settle a project fact.")

        self.assertEqual(self.run_case("unusable-for-triage", reject_triage)["status"], "draft_only")
        accepted = self.run_case("supported-necessity")
        self.assertEqual(accepted["status"], "admitted", accepted)

    def test_native_profile_requires_verified_alias_for_offline_lookup(self):
        identifier, alias = "GHSA-2345-6789-cfgh", "GO-2099-0001"
        self.use_native_target(identifier)
        self.bundle["aliases"] = [alias]
        missing = self.run_case("missing-alias")
        self.assertEqual(missing["status"], "draft_only")
        self.assertIn(alias, missing["reason"])
        self.assertEqual(self.calls, ["generate"])
        self.assertFalse(self.store.exists())
        self.profile["vulnerability"]["aliases"] = [alias]
        accepted = self.run_case("complete-aliases")
        self.assertEqual(accepted["status"], "admitted", accepted)
        store = ProfileStore(self.store)
        selection = store.match({"vulnerability_id": alias, "ecosystem": "Go", "component_name": self.target["component"]})
        self.assertEqual(selection["status"], "selected", selection)
        self.assertEqual(store.selected_document(selection)["vulnerability"]["id"], identifier)

    def test_package_warning_checks_build_scope_import_paths_and_effect(self):
        self.use_native_target("GO-2099-0001")
        scenario, = self.profile["scenarios"]
        binding = {"id": "build", "kind": "context", "description": "Selected Go build",
                   "selector": {"kind": "root_context", "name": "runtime"}}
        path = self.target["component"] + "/api"
        parameters = {"subject": "build", "at": "build", "feature": "go.build.packages",
                      "operator": "contains_any", "expected": {"literal": [path]}}
        condition = {"id": "uses_package", "kind": "environment", "parameters": parameters,
                     "support": scenario["support"]}
        scenario.update(effect="unsafe_package_use", bindings=[binding], conditions=[condition],
                        logic={"condition": "uses_package"})

        wrong_root = self.run_case("runtime")
        self.assertEqual(wrong_root["status"], "draft_only")
        self.assertIn("build root", wrong_root["reason"])
        binding["selector"]["name"] = "build"
        parameters["expected"]["literal"] = [path + "/..."]
        pattern = self.run_case("pattern")
        self.assertEqual(pattern["status"], "draft_only")
        self.assertIn("exact Go import path", pattern["reason"])
        parameters["expected"]["literal"] = ["example.org/unrelated/api"]
        unrelated = self.run_case("unrelated")
        self.assertEqual(unrelated["status"], "draft_only")
        self.assertIn("outside the declared Go component", unrelated["reason"])
        self.assertEqual(self.calls, ["generate", "generate", "generate"])
        parameters["expected"]["literal"] = [path]

        def omit_effect(review):
            review["checks"] = [c for c in review["checks"] if c["pointer"] != "/scenarios/0/effect"]

        unreviewed = self.run_case("missing-effect", omit_effect)
        self.assertEqual(unreviewed["status"], "draft_only")
        self.assertIn("/scenarios/0/effect", unreviewed["reason"])
        self.assertFalse(self.store.exists())
        accepted = self.run_case("accepted")
        self.assertEqual(accepted["status"], "admitted", accepted)
        self.assertEqual(accepted["advisory_id"], self.target["id"])

    def test_cited_effect_and_optional_scenario_question_require_independent_checks(self):
        scenario, = self.profile["scenarios"]
        scenario["effect"] = "source_described"
        scenario["manual_question"] = "Does the application rely on the returned value in this build?"
        detail = {"statement": "The component returns an incorrect value.",
                  "support": copy.deepcopy(scenario["support"])}
        self.assertEqual(self.run_case("missing-description")["status"], "draft_only")
        scenario["effect_detail"] = detail
        detail["support"]["evidence"][0]["locator"] = "fragment:missing"
        no_evidence = self.run_case("uncited")
        self.assertIn("/scenarios/0/effect_detail", no_evidence["reason"])
        self.assertEqual(self.calls.count("verify"), 0)
        detail["support"]["evidence"] = [REF.copy()]
        for field in ("effect_detail", "manual_question"):
            with self.subTest(field=field):
                pointer = "/scenarios/0/" + field

                def omit(review):
                    review["checks"] = [c for c in review["checks"] if c["pointer"] != pointer]

                rejected = self.run_case("missing-" + field, omit)
                self.assertEqual(rejected["status"], "draft_only", rejected)
                self.assertIn(pointer, rejected["reason"])

        def open_positive(review):
            next(c for c in review["checks"] if c["pointer"].endswith("/sufficiency")).update(
                status="unverified", reason="The source supplies necessary prerequisites.", missing_premises=[GAP.copy()])

        accepted = self.run_case("documented", open_positive)
        self.assertEqual(accepted["status"], "admitted", accepted)

    def test_an_unverified_version_boundary_blocks_even_a_positive_review(self):
        def mark_opt_out(review):
            next(c for c in review["checks"] if c["pointer"] == "/components/0/affected").update(
                status="unverified", reason="Protection with the published opt-out remains undetermined.")
        result = self.run_case("alternate-configuration", mark_opt_out)
        self.assertEqual(result["status"], "draft_only")
        self.assertIn("/components/0/affected", result["reason"])
        self.assertFalse(self.store.exists())

    def test_passed_review_uses_existing_admission_and_preserves_a_concurrent_winner(self):
        # Failure of an attempt-local summary must not roll back or hide publication.
        from postsca.profile_pipeline_validation import write_json

        def save(path, value):
            if path.name == "decision.json":
                raise OSError("summary unavailable")
            write_json(path, value)

        with patch("postsca.profile_pipeline.write_json", side_effect=save):
            result = self.run_case("first")
        self.assertEqual(result["status"], "admitted", result)
        self.assertEqual(result["diagnostics"][0]["code"], "decision_write_failed")
        self.assertEqual(self.calls, ["generate", "verify"])
        self.assertFalse(ProfileStore(self.store).diagnostics)
        index = (self.store / "index.json").read_bytes()
        decision = validate_admission(self.root / "first")
        registration = register_admission(self.store, decision, only_if_missing=True)
        self.assertEqual(registration["registration"]["status"], "already_active")
        self.assertEqual((self.store / "index.json").read_bytes(), index)

    def test_admit_rechecks_triage_review_citations_against_the_frozen_manifest(self):
        self.assertEqual(self.run_case("triage-citations")["status"], "admitted")
        package = self.root / "triage-citations"
        report = package / "reports/verification.json"
        document = json.loads(report.read_bytes())
        assessment = next(c for c in document["checks"] if c["pointer"] == "/scenarios/0/triage")
        assessment["evidence"] = [{"source": "fixture", "locator": "fragment:missing"}]
        report.write_text(json.dumps(document), encoding="utf-8")
        with self.assertRaisesRegex(ValueError, "triage.*fragment"):
            validate_admission(package)

    def test_bad_or_incomplete_review_keeps_both_scenarios_as_draft(self):
        copy_scenario = copy.deepcopy(self.profile["scenarios"][0])
        copy_scenario["id"] = "second"
        self.profile["scenarios"].append(copy_scenario)
        for i, mutate in enumerate((
            lambda r: r["checks"].pop(),
            lambda r: r["checks"][0].update(status="failed"),
            lambda r: r["checks"][-1].update(status="unverified", evidence=[]),
            lambda r: r["checks"][0]["evidence"][0].update(source="not_its_source"),
            lambda r: r.update(subject_sha256="0" * 64),
            lambda r: r.update(source_package_sha256="0" * 64),
        )):
            with self.subTest(i=i):
                folder = f"rejected-{i}"
                result = self.run_case(folder, mutate)
                self.assertEqual(result["status"], "draft_only", result)
                self.assertTrue(result["reason"])
                draft = json.loads((self.root / folder / "drafts/profile.json").read_bytes())
                self.assertEqual(len(draft["scenarios"]), 2)
                self.assertFalse((self.store / "index.json").exists())

    def test_unknown_draft_fragment_and_changed_manifest_block_admission(self):
        self.profile["coverage"]["support"]["evidence"][0]["locator"] = "fragment:invented"
        result = self.run_case("unknown-fragment")
        self.assertEqual(result["status"], "draft_only")
        self.assertIn("fragment", result["reason"])
        self.assertEqual(self.calls, ["generate"])
        self.profile["coverage"]["support"]["evidence"][0].update(REF)
        result = self.run_case("changed", lambda _: self.manifest.write_bytes(b"{}"))
        self.assertEqual(result["status"], "draft_only")
        self.assertIn("changed", result["reason"])
        self.assertFalse(self.store.exists())

    def test_hypothesis_is_reviewed_and_cannot_be_activated_as_an_established_fact(self):
        self.profile["scenarios"][0]["conditions"][0]["support"]["basis"] = "hypothesis"
        result = self.run_case("hypothesis")
        self.assertEqual(self.calls, ["generate", "verify"])
        self.assertEqual(result["status"], "draft_only")
        self.assertIn("/scenarios/0/conditions/0", result["reason"])
        self.assertFalse(self.store.exists())

    def test_invalid_revision_blocks_its_key_and_preserves_other_findings(self):
        self.store.mkdir()
        (self.store / "broken.json").write_text("invalid", encoding="utf-8")
        entry = {"path": "broken.json", "profile_id": "broken", "revision": 1,
                 "ecosystem": "Go", "component": self.target["component"], "cve": self.target["cve"]}
        index_path = self.store / "index.json"
        index_path.write_text(json.dumps({"store_version": 1, "active": [entry]}), encoding="utf-8")
        result = self.run_case("invalid-selected")
        self.assertEqual(result["status"], "draft_only")
        entry["component"] = "example.org/independent"
        index_path.write_text(json.dumps({"store_version": 1, "active": [entry]}), encoding="utf-8")
        result = self.run_case("independent")
        self.assertEqual(result["status"], "admitted", result)
        entries = json.loads(index_path.read_bytes())["active"]
        self.assertEqual(len(entries), 2)
        self.assertIn(entry, entries)

    def test_corrected_submission_reviews_and_registers_exact_bytes_without_generation(self):
        result = self.run_case("first", lambda r: r["checks"][0].update(status="failed"))
        self.assertEqual(result["status"], "draft_only")
        profile = json.loads((self.root / "first/drafts/profile.json").read_bytes())
        profile["coverage"]["description"] = "Corrected, independently reviewed scope."
        submitted = (json.dumps(profile, ensure_ascii=True) + "\r\n\n").encode("utf-8")
        result = self.run_case("revised", draft=submitted)
        self.assertEqual(result["status"], "admitted", result)
        self.assertEqual(self.calls, ["generate", "verify", "verify"])
        self.assertEqual((self.root / "revised/drafts/profile.json").read_bytes(), submitted)
        selected, = ProfileStore(self.store).index["active"]
        self.assertEqual((self.store / selected["path"]).read_bytes(), submitted)
