"""Representation and reference regressions for profile/schema pair 0.2.0."""
import copy
import json
from pathlib import Path
import unittest

from postsca.profile_resources import load_resources
from postsca.profile_validation import validate_profile


ROOT = Path(__file__).resolve().parents[1]
FIXTURES = ROOT / "tests/fixtures/bindings-v020"


def control_cases():
    """Yield inspectable profiles and required diagnostics for the review script.

    An empty expected-code list means no diagnostic is permitted. For invalid
    controls these are required codes; subsequent dependent checks can add more.
    """
    baseline = json.loads((FIXTURES / "valid-profile.json").read_bytes())

    def example(name, edit, codes):
        document = copy.deepcopy(baseline)
        edit(document["scenarios"][0])
        return name, document, codes

    def binding(scenario, identifier):
        return next(row for row in scenario["bindings"] if row["id"] == identifier)

    def cycle(scenario):
        scenario["bindings"].extend([
            {"id": "value_a", "kind": "value", "selector": {"kind": "element",
             "of": "request_object", "key": {"binding": "value_b"}}, "description": "Key-cycle control"},
            {"id": "value_b", "kind": "value", "selector": {"kind": "member",
             "of": "value_a", "path": ["child"]}, "description": "Key-cycle control"}])

    def operand_cycle(scenario):
        cycle(scenario)
        scenario["conditions"][2]["parameters"].update(subject="lookup_key", feature="http.header.name",
            expected={"binding": "value_a", "feature": "http.header.name"})

    yield "valid_external_context_and_keys", baseline, []
    yield "valid_receiver_spellings", json.loads((FIXTURES / "methods-profile.json").read_bytes()), []
    yield example("literal_equal_to_binding_id", lambda s: binding(s, "literal_lookup")["selector"].update(
        key={"literal": "literal_lookup"}), [])
    yield example("opaque_literal_key", lambda s: binding(s, "literal_lookup")["selector"].update(
        key={"literal": {"binding": "missing", "of": "literal_lookup"}}), [])
    yield example("reference_equal_to_binding_id", lambda s: binding(s, "literal_lookup")["selector"].update(
        key={"binding": "literal_lookup"}), ["BINDING_CYCLE"])
    yield example("unknown_key_reference", lambda s: binding(s, "other_request")["selector"].update(
        key={"binding": "missing"}), ["UNKNOWN_BINDING"])
    yield example("wrong_key_reference_kind", lambda s: binding(s, "other_request")["selector"].update(
        key={"binding": "unmarshal"}), ["BINDING_KIND"])
    yield example("cycle_through_key_and_of", cycle, ["BINDING_CYCLE"])
    yield example("unknown_additional_operand", lambda s: s["conditions"][2]["parameters"]["expected"].update(
        binding="missing"), ["UNKNOWN_BINDING"])
    yield example("wrong_additional_operand_kind", lambda s: s["conditions"][2]["parameters"]["expected"].update(
        binding="lookup_key"), ["BINDING_KIND"])
    yield example("cycle_reached_through_additional_operand", operand_cycle, ["BINDING_CYCLE"])
    yield example("invalid_environment_at_object", lambda s: s["conditions"][1]["parameters"].update(
        at="request_object"), ["BINDING_KIND"])
    yield example("invalid_data_property_at_context", lambda s: s["conditions"][2]["parameters"].update(
        at="runtime"), ["BINDING_KIND"])
    yield example("invalid_root_output_kind", lambda s: binding(s, "runtime").update(kind="object"), ["SELECTOR_KIND"])
    yield example("ambiguous_method_name", lambda s: binding(s, "unmarshal")["selector"].update(
        names=["Reader.Read"]), ["GO_SYMBOL"])
    yield example("subpackage_selector", lambda s: binding(s, "unmarshal")["selector"].update(
        package="gopkg.in/yaml.v2/internal/scanner"), [])
    yield example("package_outside_component", lambda s: binding(s, "unmarshal")["selector"].update(
        package="example.org/unrelated"), ["PACKAGE_COMPONENT"])


class BindingV020Tests(unittest.TestCase):
    def setUp(self):
        self.profile = json.loads((FIXTURES / "valid-profile.json").read_bytes())
        self.scenario = self.profile["scenarios"][0]

    def binding(self, name):
        return next(row for row in self.scenario["bindings"] if row["id"] == name)

    def condition(self, name):
        return next(row for row in self.scenario["conditions"] if row["id"] == name)

    def invalid(self, code, suffix=None):
        errors = validate_profile(self.profile)
        matches = [row for row in errors if row["code"] == code]
        self.assertTrue(matches, errors)
        if suffix:
            self.assertTrue(any(row["pointer"].endswith(suffix) for row in matches), errors)
        return errors

    def add_binding(self, identifier, kind, selector):
        self.scenario["bindings"].append({"id": identifier, "kind": kind,
            "selector": selector, "description": "Synthetic binding regression"})

    def add_key_cycle(self):
        self.add_binding("value_a", "value", {"kind": "element", "of": "request_object",
            "key": {"binding": "value_b"}})
        self.add_binding("value_b", "value", {"kind": "member", "of": "value_a", "path": ["child"]})

    def test_saved_control_profiles_are_valid_and_not_mutated(self):
        for path in sorted(FIXTURES.glob("*-profile.json")):
            with self.subTest(path=path.name):
                original = path.read_bytes()
                document = json.loads(original)
                before = copy.deepcopy(document)
                self.assertEqual([], validate_profile(document))
                self.assertEqual(document, before)
                self.assertEqual(path.read_bytes(), original)

    def test_root_context_names_and_context_member_output_kinds(self):
        for name in ("build", "runtime", "deployment"):
            for output in ("context", "object", "value"):
                with self.subTest(name=name, output=output):
                    self.binding("runtime")["selector"]["name"] = name
                    self.add_binding("extra_member", output,
                        {"kind": "member", "of": "runtime", "path": ["nested", "property"]})
                    try:
                        self.assertEqual([], validate_profile(self.profile))
                    finally:
                        self.scenario["bindings"].pop()

    def test_environment_at_accepts_context_operation_and_event(self):
        self.add_binding("observed", "event", {"kind": "event", "of": "unmarshal"})
        for at in ("runtime", "unmarshal", "observed"):
            with self.subTest(at=at):
                self.condition("environment_check")["parameters"]["at"] = at
                self.assertEqual([], validate_profile(self.profile))

    def test_environment_at_rejects_object_and_other_conditions_reject_context(self):
        self.condition("environment_check")["parameters"]["at"] = "request_object"
        self.invalid("BINDING_KIND", "/parameters/at")
        self.condition("environment_check")["parameters"]["at"] = "runtime"
        self.condition("compare_ports")["parameters"]["at"] = "runtime"
        self.invalid("BINDING_KIND", "/parameters/at")

    def test_root_and_member_require_compatible_binding_kinds(self):
        self.binding("runtime")["kind"] = "object"
        self.invalid("SELECTOR_KIND")
        self.binding("runtime")["kind"] = "context"
        self.binding("lookup_key")["selector"]["of"] = "actor"
        self.invalid("BINDING_KIND", "/selector/of")

    def test_context_members_cannot_be_invented_from_plain_values_or_objects(self):
        self.binding("render_context")["selector"]["of"] = "request_object"
        self.invalid("SELECTOR_KIND")
        self.binding("render_context")["selector"]["of"] = "lookup_key"
        self.invalid("SELECTOR_KIND")

    def test_element_key_reference_requires_existing_value_binding(self):
        key = self.binding("other_request")["selector"]["key"]
        key["binding"] = "missing"
        self.invalid("UNKNOWN_BINDING", "/selector/key/binding")
        key["binding"] = "unmarshal"
        self.invalid("BINDING_KIND", "/selector/key/binding")

    def test_key_literal_matching_binding_identifier_remains_literal(self):
        # This would create a self-cycle if literal text were treated as an ID.
        self.binding("literal_lookup")["selector"]["key"] = {"literal": "literal_lookup"}
        self.assertEqual([], validate_profile(self.profile))
        self.binding("literal_lookup")["selector"]["key"] = {"literal": "missing"}
        self.assertEqual([], validate_profile(self.profile))
        self.binding("literal_lookup")["selector"]["key"] = {"binding": "literal_lookup"}
        self.invalid("BINDING_CYCLE")

    def test_key_requires_discriminated_literal_or_reference(self):
        selector = self.binding("literal_lookup")["selector"]
        for key in ("lookup_key", {"literal": "lookup_key", "binding": "lookup_key"},
                    {}):
            with self.subTest(key=key):
                selector["key"] = key
                self.invalid("SCHEMA")
        selector.pop("key")
        self.invalid("SCHEMA")

    def test_element_integer_key_is_a_literal(self):
        self.binding("literal_lookup")["selector"]["key"] = {"literal": 0}
        self.assertEqual([], validate_profile(self.profile))

    def test_element_key_literal_is_opaque_json_not_a_reference_tree(self):
        from postsca.profile_bindings import iter_binding_references
        schema, catalog = load_resources("0.2.0", "0.2.0")
        selector = self.binding("literal_lookup")["selector"]
        for literal in (None, True, ["missing", "literal_lookup"],
                        {"binding": "missing", "of": "literal_lookup", "at": "unknown"}):
            with self.subTest(literal=literal):
                selector["key"] = {"literal": literal}
                before = copy.deepcopy(selector)
                self.assertEqual([], validate_profile(self.profile))
                refs = list(iter_binding_references(selector, schema, catalog, "selector"))
                self.assertEqual([("request_object", ("of",))],
                                 [(row.identifier, row.path) for row in refs])
                self.assertEqual(before, selector)

    def test_cycle_can_cross_key_reference_and_selector_of(self):
        self.add_key_cycle()
        errors = self.invalid("BINDING_CYCLE")
        self.assertNotIn("SCHEMA", {row["code"] for row in errors})

    def test_additional_operand_requires_existing_compatible_binding(self):
        expected = self.condition("compare_ports")["parameters"]["expected"]
        expected["binding"] = "missing"
        self.invalid("UNKNOWN_BINDING", "/parameters/expected/binding")
        expected["binding"] = "lookup_key"
        self.invalid("BINDING_KIND", "/parameters/expected/binding")
        expected.update(binding="runtime", feature="runtime.java.major")
        self.assertEqual([], validate_profile(self.profile))
        expected["feature"] = "html.interpretation"
        self.invalid("OPERAND_TYPE", "/parameters/expected")

    def test_additional_operand_traverses_binding_cycle(self):
        self.add_key_cycle()
        parameters = self.condition("compare_ports")["parameters"]
        parameters.update(subject="lookup_key", feature="http.header.name",
                          expected={"binding": "value_a", "feature": "http.header.name"})
        errors = self.invalid("BINDING_CYCLE")
        self.assertNotIn("SCHEMA", {row["code"] for row in errors})

    def test_literal_operand_objects_never_introduce_binding_references(self):
        self.condition("compare_ports")["parameters"]["expected"] = {
            "literal": {"binding": "missing", "at": "missing", "key": {"binding": "missing"}}}
        errors = self.invalid("LITERAL_TYPE")
        self.assertNotIn("UNKNOWN_BINDING", {row["code"] for row in errors})

    def test_negation_accounts_for_additional_operand_and_its_key_dependencies(self):
        comparison = copy.deepcopy(self.condition("compare_ports"))
        positive = copy.deepcopy(comparison)
        positive["id"] = "positive"
        positive["parameters"]["expected"] = {"literal": 80}
        self.scenario["conditions"] = [positive, comparison]
        self.scenario["logic"] = {"all": [{"condition": "positive"},
            {"not": {"condition": "compare_ports"}}]}
        self.invalid("UNBOUND_NEGATION")
        other_positive = copy.deepcopy(positive)
        other_positive["id"] = "other_positive"
        other_positive["parameters"]["subject"] = "other_request"
        self.scenario["conditions"].append(other_positive)
        self.scenario["logic"]["all"].insert(0, {"condition": "other_positive"})
        self.assertEqual([], validate_profile(self.profile))

    def test_symbols_distinguish_receiver_type_and_pointer(self):
        document = json.loads((FIXTURES / "methods-profile.json").read_bytes())
        self.assertEqual([], validate_profile(document))
        selectors = [row["selector"] for row in document["scenarios"][0]["bindings"]
                     if row["selector"]["kind"] == "symbol"]
        names = {name for selector in selectors for name in selector["names"]}
        self.assertTrue({"(Reader).Read", "(*Reader).Read", "(OtherReader).Read"} <= names)
        self.binding("unmarshal")["selector"]["names"] = ["(Читатель).Читать"]
        self.assertEqual([], validate_profile(self.profile))

    def test_ambiguous_or_invalid_go_symbol_spelling_is_rejected(self):
        for name in ("Reader.Read", "(**Reader).Read", "(*pkg.Reader).Read", ".Read",
                     "(*Reader).", "func", "_", "(Reader).func"):
            with self.subTest(name=name):
                self.binding("unmarshal")["selector"]["names"] = [name]
                self.invalid("GO_SYMBOL", "/selector/names/0")

    def test_symbol_package_is_explicit_and_separate_from_module(self):
        selector = self.binding("unmarshal")["selector"]
        selector["package"] = "gopkg.in/yaml.v2/internal/scanner"
        self.assertEqual([], validate_profile(self.profile))
        selector["package"] = "example.org/unrelated"
        self.invalid("PACKAGE_COMPONENT", "/selector/package")
        selector["package"] = "gopkg.in/yaml.v2/../other"
        self.invalid("GO_PACKAGE", "/selector/package")
        selector.pop("package")
        self.invalid("SCHEMA")

    def test_schema_driven_walker_reads_only_structural_references(self):
        from postsca.profile_bindings import iter_binding_references
        schema, catalog = load_resources("0.2.0", "0.2.0")
        selector = self.binding("other_request")["selector"]
        refs = list(iter_binding_references(selector, schema, catalog, "selector"))
        self.assertEqual({("request_object", ("of",)), ("lookup_key", ("key", "binding"))},
                         {(row.identifier, row.path) for row in refs})
        selector = self.binding("literal_lookup")["selector"]
        refs = list(iter_binding_references(selector, schema, catalog, "selector"))
        self.assertEqual([("request_object", ("of",))], [(row.identifier, row.path) for row in refs])
        refs = list(iter_binding_references(self.condition("compare_ports"), schema, catalog, "condition"))
        self.assertIn(("other_request", ("parameters", "expected", "binding")),
                      {(row.identifier, row.path) for row in refs})

    def test_walker_covers_all_condition_reference_slots(self):
        from postsca.profile_bindings import iter_binding_references
        schema, catalog = load_resources("0.2.0", "0.2.0")
        cases = [
            ("operation", {"subject": "op", "state": "present"}, {"op"}),
            ("data_flow", {"from": "src", "to": "dst", "relation": "derived_from", "at": "op"},
             {"src", "dst", "op"}),
            ("data_control", {"subject": "data", "actor": "actor", "extent": "choose", "at": "op"},
             {"data", "actor", "op"}),
            ("data_property", {"subject": "request", "feature": "http.request.port", "operator": "eq",
                "expected": {"binding": "other", "feature": "http.request.port"}, "at": "op", "interpretation": "actual"},
             {"request", "other", "op"}),
            ("configuration", {"subject": "policy", "feature": "bluemonday.policy.allowed_elements",
                "operator": "contains_all", "expected": {"literal": ["op", "missing"]}, "at": "op"}, {"policy", "op"}),
            ("environment", {"subject": "ctx", "feature": "runtime.java.major", "operator": "eq",
                "expected": {"binding": "other_ctx", "feature": "runtime.java.major"}, "at": "ctx"}, {"ctx", "other_ctx"}),
            ("authorization", {"principal": "actor", "resource": "resource", "action": "write",
                "decision": "allowed", "at": "op"}, {"actor", "resource", "op"}),
            ("sequence", {"events": ["first", "second"], "context": "ctx", "relation": "precedes"},
             {"first", "second", "ctx"}),
            ("protection", {"subject": "ctx", "mechanism": "html.execution_prevention", "at": "op",
                "protects": ["data", "event"], "effect": "cross_site_scripting"}, {"ctx", "op", "data", "event"}),
        ]
        for kind, parameters, expected in cases:
            with self.subTest(kind=kind):
                condition = {"id": "test", "kind": kind, "parameters": parameters,
                             "support": self.scenario["support"]}
                refs = list(iter_binding_references(condition, schema, catalog, "condition"))
                self.assertEqual(expected, {row.identifier for row in refs})
                self.assertTrue(all(row.path[0] == "parameters" for row in refs))

    def test_current_legacy_profiles_remain_valid_without_new_selectors(self):
        for path in (ROOT / "tests/fixtures/registry").rglob("*.json"):
            if path.name == "index.json" or path.name.startswith("."):
                continue
            document = json.loads(path.read_bytes())
            if document.get("schema_version") in {"0.1.1", "0.1.2"}:
                with self.subTest(path=str(path.relative_to(ROOT))):
                    self.assertEqual([], validate_profile(document))


if __name__ == "__main__":
    unittest.main()
