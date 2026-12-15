import copy
import json
from pathlib import Path
import unittest

from postsca.profile_validation import profile_keys, validate_profile


ROOT = Path(__file__).resolve().parents[1]


class ProfileValidationTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        folder = ROOT / "tests/fixtures/registry" / "CVE-2019-11254"
        cls.historical = json.loads((folder / "1.json").read_text(encoding="utf-8"))
        cls.current = json.loads((folder / "2.json").read_text(encoding="utf-8"))

    def assert_invalid(self, profile, code):
        errors = validate_profile(profile)
        self.assertIn(code, {error["code"] for error in errors}, errors)
        for error in errors:
            self.assertEqual({"code", "pointer", "message"}, set(error))
            self.assertTrue(error["pointer"] == "" or error["pointer"].startswith("/"))
        return errors

    def logical_profile(self, expression):
        """Use independently selected operations to expose cross-branch leaks."""
        profile = copy.deepcopy(self.current)
        scenario = profile["scenarios"][0]
        support = copy.deepcopy(scenario["conditions"][0]["support"])
        subjects = {
            "a_present": ("call_a", "present"),
            "a_reachable": ("call_a", "reachable"),
            "b_present": ("call_b", "present"),
            "b_reachable": ("call_b", "reachable"),
            "shared_present": ("shared", "present"),
        }
        used = set()

        def collect(node):
            if "condition" in node:
                used.add(node["condition"])
            elif "not" in node:
                collect(node["not"])
            else:
                for child in node.get("all", node.get("any")):
                    collect(child)

        collect(expression)
        component = profile["components"][0]["id"]
        scenario["bindings"] = [
            {"id": subject, "kind": "operation",
             "selector": {"kind": "symbol", "component": component, "names": ["Unmarshal"]},
             "description": "A selected operation in this branch"}
            for subject in sorted({subjects[ident][0] for ident in used})
        ]
        scenario["conditions"] = [
            {"id": ident, "kind": "operation",
             "parameters": {"subject": subjects[ident][0], "state": subjects[ident][1]},
             "support": copy.deepcopy(support)}
            for ident in sorted(used)
        ]
        scenario["logic"] = expression
        return profile

    def test_archived_and_current_profiles_have_exact_keys_and_are_not_mutated(self):
        for original in (self.historical, self.current):
            with self.subTest(schema=original["schema_version"]):
                profile = copy.deepcopy(original)
                self.assertEqual([], validate_profile(profile))
                self.assertEqual([("CVE-2019-11254", "Go", "gopkg.in/yaml.v2")], profile_keys(profile))
                self.assertEqual(original, profile)

    def test_purl_is_optional_only_in_new_schema(self):
        for original, valid in ((self.historical, False), (self.current, True)):
            with self.subTest(schema=original["schema_version"]):
                profile = copy.deepcopy(original)
                profile["components"][0].pop("purl", None)
                if valid:
                    self.assertEqual([], validate_profile(profile))
                else:
                    self.assert_invalid(profile, "SCHEMA")

    def test_purl_must_match_full_component_name_and_ecosystem(self):
        cases = [
            ({"purl": "pkg:golang/gopkg.in/yaml.v3"}, "PURL_NAME"),
            ({"name": "yaml.v2"}, "PURL_NAME"),
            ({"purl": "pkg:composer/gopkg.in/yaml.v2"}, "PURL_ECOSYSTEM"),
            ({"ecosystem": "npm"}, "PURL_ECOSYSTEM"),
        ]
        for changes, code in cases:
            with self.subTest(changes=changes):
                profile = copy.deepcopy(self.current)
                profile["components"][0].update(changes)
                errors = self.assert_invalid(profile, code)
                self.assertIn("/components/0/purl", [e["pointer"] for e in errors if e["code"] == code])

    def test_purl_identity_preserves_supported_ecosystem_names(self):
        cases = [
            ("Go", "gopkg.in/yaml.v2", "pkg:golang/gopkg.in/yaml.v2@v2.2.7?repository_url=https://proxy.golang.org#src"),
            ("Go", "github.com/microcosm-cc/bluemonday", "pkg:golang/github.com/microcosm-cc/bluemonday"),
            ("npm", "jsonwebtoken", "pkg:npm/jsonwebtoken"),
            ("npm", "@angular/animation", "pkg:npm/%40angular/animation@12.3.1"),
            ("Composer", "guzzlehttp/guzzle", "pkg:composer/guzzlehttp/guzzle"),
            ("Maven", "org.example:library", "pkg:maven/org.example/library"),
            ("PyPI", "example-package", "pkg:pypi/example-package"),
        ]
        for ecosystem, name, purl in cases:
            with self.subTest(purl=purl):
                profile = copy.deepcopy(self.current)
                profile["components"][0].update(ecosystem=ecosystem, name=name, purl=purl)
                self.assertEqual([], validate_profile(profile))

    def test_malformed_purl_cannot_supply_an_identity(self):
        for purl in (
            "pkg:", "pkg:golang/", "pkg:golang/yaml.v2",
            "pkg:golang/gopkg.in/yaml.v2%ZZ", "pkg:golang/gopkg.in/yaml.v2%FF",
            "pkg:golang/gopkg.in%2Fyaml.v2", "pkg:golang/gopkg.in/yaml.v2?arch=amd64&arch=arm64",
        ):
            with self.subTest(purl=purl):
                profile = copy.deepcopy(self.current)
                profile["components"][0]["purl"] = purl
                errors = self.assert_invalid(profile, "INVALID_PURL")
                self.assertIn("/components/0/purl", [e["pointer"] for e in errors])

    def test_schema_migration_changes_only_version_markers_and_purl_requirement(self):
        folder = ROOT / "postsca" / "schemas"
        original = json.loads((folder / "profile-0.1.1.schema.json").read_text(encoding="utf-8"))
        current = json.loads((folder / "profile.schema.json").read_text(encoding="utf-8"))
        original["$id"] = "urn:vkr:cve-profile:schema:0.1.2"
        original["properties"]["$schema"]["const"] = original["$id"]
        original["properties"]["schema_version"]["const"] = "0.1.2"
        original["$defs"]["component"]["required"].remove("purl")
        self.assertEqual(original, current)

    def test_broken_references_and_binding_types(self):
        mutations = [
            (lambda p: p["coverage"].update(component_refs=["missing"]), "UNKNOWN_COMPONENT"),
            (lambda p: p["scenarios"][0]["conditions"][0]["support"]["evidence"][0].update(source="missing"), "UNKNOWN_SOURCE"),
            (lambda p: p["scenarios"][0]["conditions"][0]["parameters"].update(subject="missing"), "UNKNOWN_BINDING"),
            (lambda p: p["scenarios"][0]["conditions"][0]["parameters"].update(subject="input"), "BINDING_KIND"),
            (lambda p: p["scenarios"][0]["logic"]["all"][0].update(condition="missing"), "UNKNOWN_CONDITION"),
        ]
        for mutate, code in mutations:
            with self.subTest(code=code):
                profile = copy.deepcopy(self.current)
                mutate(profile)
                self.assert_invalid(profile, code)

    def test_duplicate_component_identity_cannot_introduce_a_second_affected_scope(self):
        profile = copy.deepcopy(self.current)
        duplicate = copy.deepcopy(profile["components"][0])
        duplicate["id"] = "another_yaml"
        duplicate["affected"]["intervals"][0]["upper"]["value"] = "v9.0.0"
        profile["components"].append(duplicate)
        self.assert_invalid(profile, "DUPLICATE_COMPONENT_IDENTITY")

    def test_complete_coverage_only_checks_gaps_in_intersecting_component_scope(self):
        profile = copy.deepcopy(self.current)
        original_id = profile["components"][0]["id"]
        other = copy.deepcopy(profile["components"][0])
        other.update(id="other", name="example.org/other", purl="pkg:golang/example.org/other")
        profile["components"].append(other)
        first = profile["scenarios"][0]
        first["known_gaps"] = []
        second = copy.deepcopy(first)
        second.update(id="other_scenario", component_refs=["other"], known_gaps=["Other component has an unresolved gap"])
        for binding in second["bindings"]:
            if binding["selector"].get("component") == original_id:
                binding["selector"]["component"] = "other"
        profile["scenarios"].append(second)
        profile["coverage"].update(mode="complete_for_component_scope", component_refs=[original_id], known_gaps=[])
        self.assertEqual([], validate_profile(profile), "Gaps outside the claimed component scope are allowed")

        gaps_in_covered = copy.deepcopy(profile)
        gaps_in_covered["scenarios"][0]["known_gaps"] = ["Gap in the covered component"]
        errors = self.assert_invalid(gaps_in_covered, "COVERAGE_GAPS")
        self.assertEqual(["/scenarios/0/known_gaps"],
                         [e["pointer"] for e in errors if e["code"] == "COVERAGE_GAPS"])

        mixed = copy.deepcopy(profile)
        mixed["scenarios"][1]["component_refs"].append(original_id)
        errors = self.assert_invalid(mixed, "COVERAGE_GAPS")
        self.assertEqual(["/scenarios/1/known_gaps"],
                         [e["pointer"] for e in errors if e["code"] == "COVERAGE_GAPS"])

    def test_binding_cycle_is_a_semantic_error(self):
        profile = copy.deepcopy(self.current)
        profile["scenarios"][0]["bindings"][1]["selector"] = {
            "kind": "member", "of": "input", "path": ["child"]
        }
        errors = self.assert_invalid(profile, "BINDING_CYCLE")
        self.assertNotIn("SCHEMA", {error["code"] for error in errors})

    def test_nested_alternatives_ground_each_negation_in_its_own_branch(self):
        expression = {"all": [
            {"condition": "shared_present"},
            {"any": [
                {"all": [
                    {"condition": "a_present"},
                    {"any": [
                        {"not": {"condition": "a_reachable"}},
                        {"condition": "b_present"},
                    ]},
                ]},
                {"all": [
                    {"condition": "b_present"},
                    {"not": {"condition": "b_reachable"}},
                ]},
            ]},
        ]}
        self.assertEqual([], validate_profile(self.logical_profile(expression)))

    def test_binding_in_another_alternative_cannot_ground_negation(self):
        expression = {"any": [
            {"all": [
                {"condition": "a_present"},
                {"any": [
                    {"not": {"condition": "a_reachable"}},
                    {"condition": "b_present"},
                ]},
            ]},
            {"all": [
                {"condition": "b_present"},
                {"not": {"condition": "a_reachable"}},
            ]},
        ]}
        errors = self.assert_invalid(self.logical_profile(expression), "UNBOUND_NEGATION")
        self.assertEqual(["/scenarios/0/logic/any/1/all/1/not"],
                         [error["pointer"] for error in errors if error["code"] == "UNBOUND_NEGATION"])

    def test_bindings_guaranteed_by_every_alternative_can_ground_common_negation(self):
        expression = {"all": [
            {"any": [
                {"condition": "a_present"},
                {"condition": "a_reachable"},
            ]},
            {"not": {"condition": "a_reachable"}},
        ]}
        self.assertEqual([], validate_profile(self.logical_profile(expression)))

    def test_common_negation_cannot_use_binding_present_in_only_one_alternative(self):
        expression = {"all": [
            {"any": [{"condition": "a_present"}, {"condition": "b_present"}]},
            {"not": {"condition": "a_reachable"}},
        ]}
        self.assert_invalid(self.logical_profile(expression), "UNBOUND_NEGATION")

    def test_direct_and_nested_contradictions_are_rejected(self):
        expressions = [
            {"all": [
                {"condition": "a_present"},
                {"condition": "a_reachable"},
                {"not": {"condition": "a_reachable"}},
            ]},
            {"all": [
                {"condition": "a_present"},
                {"condition": "b_present"},
                {"any": [{"condition": "a_reachable"}, {"condition": "b_reachable"}]},
                {"not": {"condition": "a_reachable"}},
                {"not": {"condition": "b_reachable"}},
            ]},
        ]
        for expression in expressions:
            with self.subTest(expression=expression):
                self.assert_invalid(self.logical_profile(expression), "CONTRADICTORY_LOGIC")

    def test_opposite_conditions_in_separate_alternatives_are_valid(self):
        expression = {"all": [
            {"condition": "a_present"},
            {"any": [
                {"condition": "a_reachable"},
                {"not": {"condition": "a_reachable"}},
            ]},
        ]}
        self.assertEqual([], validate_profile(self.logical_profile(expression)))

    def test_literal_support_is_not_parsed_as_profile_evidence(self):
        profile = copy.deepcopy(self.current)
        profile["scenarios"][0]["conditions"][2]["parameters"]["expected"] = {
            "literal": {"support": {"evidence": [{"source": "missing"}]}}
        }
        errors = self.assert_invalid(profile, "UNKNOWN_CLASS")
        self.assertNotIn("UNKNOWN_SOURCE", {error["code"] for error in errors})

    def test_numeric_confidence_does_not_replace_source_evidence(self):
        profile = copy.deepcopy(self.current)
        profile["coverage"]["support"]["confidence"] = 0.99
        self.assert_invalid(profile, "SCHEMA")
        del profile["coverage"]["support"]["confidence"]
        profile["coverage"]["support"]["evidence"] = []
        self.assert_invalid(profile, "SCHEMA")

    def test_source_uri_and_dates_are_checked(self):
        for field, value in (("url", "not a valid URI"), ("retrieved_on", "2026-02-30")):
            with self.subTest(field=field):
                profile = copy.deepcopy(self.current)
                profile["sources"][0][field] = value
                errors = self.assert_invalid(profile, "SCHEMA")
                self.assertIn("/sources/0/" + field, [error["pointer"] for error in errors])


if __name__ == "__main__":
    unittest.main()
