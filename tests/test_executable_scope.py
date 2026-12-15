import unittest

from postsca.engine import evaluate_scenario
from postsca.executable_scope import HTML, HTTP2, NET, NORM, SETTINGS, TEXT, scope_disproof
from postsca.exclusion_coverage import html_parser_entries
from postsca.yaml_input import observe_yaml_input


class Session:
    executable_scope_supported = True
    snapshot_id = "test"

    def __init__(self, closed):
        self.record = {}
        self.runner = type("Runner", (), {"commands": [self.record]})()
        self.closed = closed

    def executable_scope(self):
        return {"closed_packages": self.closed, "limiter_order": None}


class ExecutableScopeTests(unittest.TestCase):
    def setUp(self):
        self.profile = {"components": [{"id": "dep", "ecosystem": "Go", "name": NET}]}
        self.scenario = {"id": "test", "component_refs": ["dep"], "bindings": [
            {"id": "build", "selector": {"kind": "root_context", "name": "build"}}],
            "conditions": [
                {"id": "member", "kind": "environment", "support": {"basis": "stated"}, "parameters": {
                    "feature": "go.build.packages", "operator": "contains_any", "subject": "build",
                    "expected": {"literal": [HTTP2]}}},
                {"id": "behavior", "kind": "source_stated", "support": {"basis": "stated"},
                 "parameters": {"statement": SETTINGS}}],
            "logic": {"all": [{"condition": "member"}, {"condition": "behavior"}]}}

    def test_runtime_disproof_preserves_graph_membership(self):
        proof = scope_disproof(self.profile, self.scenario, Session({HTTP2: "absent"}))
        self.assertEqual(proof["cases"][0]["false_conditions"], ["behavior"])
        result = evaluate_scenario(self.scenario, [], applicability="TRUE", executable_disproof=proof,
            invariant_facts={"member": {"value": "TRUE", "proof_ref": "/graph"}})
        self.assertEqual(result["invariant_evaluation"]["facts"]["member"]["value"], "TRUE")
        self.assertEqual(result["reason_code"], "affected_implementation_not_executable")

    def test_live_implementation_and_unrecognised_text(self):
        self.assertIsNone(scope_disproof(self.profile, self.scenario, Session({})))
        self.scenario["conditions"][1]["parameters"]["statement"] = "HTTP/2 is enabled on another endpoint."
        self.assertIsNone(scope_disproof(self.profile, self.scenario, Session({HTTP2: "absent"})))

    def test_html_disproof_requires_runtime_event_and_exact_package(self):
        member, behavior = self.scenario["conditions"]
        member["parameters"]["expected"] = {"literal": [HTML]}
        self.scenario["bindings"].extend([
            {"id": "runtime", "selector": {"kind": "root_context", "name": "runtime"}},
            {"id": "parse", "selector": {"kind": "domain_object", "type": "web.html.parse", "context": "runtime"}}])
        behavior.update(kind="domain_property", parameters={"subject": "parse", "property": "web.processing.action",
                         "operator": "eq", "expected": {"literal": "parse_html"}})
        self.assertIsNone(scope_disproof(self.profile, self.scenario, Session({})))
        self.assertIsNotNone(scope_disproof(self.profile, self.scenario, Session({HTML: "audited"})))
        behavior["parameters"]["expected"] = {"literal": "render_html"}
        self.assertIsNone(scope_disproof(self.profile, self.scenario, Session({HTML: "audited"})))

    def test_unclosed_alternative_and_different_owner(self):
        self.scenario["logic"]["all"][1] = {"any": [{"condition": "behavior"}, {"condition": "another"}]}
        self.assertIsNone(scope_disproof(self.profile, self.scenario, Session({HTTP2: "absent"})))
        self.profile["components"][0]["name"] = "stdlib"
        self.scenario["logic"]["all"][1] = {"condition": "behavior"}
        self.assertIsNone(scope_disproof(self.profile, self.scenario, Session({HTTP2: "absent"})))

    def test_dom_family_is_distinct_from_tokenizer_and_graph_membership(self):
        session = Session({})
        session.executable_scope = lambda: {"absent_families": {"html_dom_parse": {"package": HTML}},
                                             "closed_packages": {}}
        member, action = self.scenario["conditions"]
        member["parameters"]["expected"]["literal"] = [HTML]
        self.scenario["bindings"].extend([
            {"id": "runtime", "selector": {"kind": "root_context", "name": "runtime"}},
            {"id": "event", "selector": {"kind": "domain_object", "type": "web.html.parse", "context": "runtime"}}])
        action.update(kind="domain_property", parameters={"subject": "event", "operator": "eq",
                      "property": "web.processing.action", "expected": {"literal": "parse_html"}})
        proof = scope_disproof(self.profile, self.scenario, session)
        self.assertEqual(proof["cases"][0]["false_conditions"], ["behavior"])
        self.scenario["bindings"][-1]["selector"]["type"] = "web.html.token"
        action["parameters"].update(property="web.html.token_recipient", expected={"literal": "direct_tokenizer_client"})
        self.assertIsNone(scope_disproof(self.profile, self.scenario, session))

    def test_limiter_order_must_disprove_every_case(self):
        proof = {"code": "body_limiter_header_order", "cases": [
            {"false_conditions": ["overlap"]}, {"false_conditions": ["reader", "handler"]}]}
        limit = {"any": [{"condition": "reader"}, {"condition": "handler"}]}
        self.scenario["logic"] = {"all": [limit, {"condition": "overlap"}]}
        self.assertEqual(evaluate_scenario(self.scenario, [], executable_disproof=proof)["verdict"], "EXCLUDED")
        limit["any"].append({"condition": "another_limiter"})
        self.assertEqual(evaluate_scenario(self.scenario, [], executable_disproof=proof)["verdict"], "UNKNOWN")

    def test_missing_iterator_does_not_exclude_other_normalization_paths(self):
        self.profile["components"][0]["name"] = TEXT
        member, action = self.scenario["conditions"]
        member["parameters"]["expected"]["literal"] = [NORM]
        self.scenario["bindings"].extend([
            {"id": "runtime", "selector": {"kind": "root_context", "name": "runtime"}},
            {"id": "input", "selector": {"kind": "domain_object", "type": "web.text.input", "context": "runtime"}}])
        action.update(kind="domain_property", parameters={"subject": "input", "operator": "eq",
                      "property": "web.text.normalization_engine", "expected": {"literal": "xtext_norm_iter"}})
        session = Session({})
        session.executable_scope = lambda: {"absent_families": {"norm_iter": {"package": NORM}},
                                             "closed_packages": {}}
        self.assertIsNotNone(scope_disproof(self.profile, self.scenario, session))
        self.scenario["logic"] = {"any": [self.scenario["logic"], {"condition": "another_path"}]}
        self.assertIsNone(scope_disproof(self.profile, self.scenario, session))

    def test_parser_entry_coverage_rejects_other_packages_and_missing_entries(self):
        names = ["Parse", "ParseFragment", "ParseWithOptions", "ParseFragmentWithOptions"]
        guard = {"component": "dep", "entry_points": names}
        scenario = {"bindings": [{"id": name, "selector": {"kind": "symbol", "package": HTML,
                     "names": [name], "component": "dep"}} for name in names]}
        self.assertTrue(html_parser_entries(guard, scenario))
        self.assertFalse(html_parser_entries({**guard, "entry_points": names[:3]}, scenario))
        scenario["bindings"][0]["selector"]["package"] = "another/html"
        self.assertFalse(html_parser_entries(guard, scenario))

    def test_yaml_unrestricted_requires_identity_of_first_argument(self):
        module = "gopkg.in/yaml.v2"
        scenario = {"bindings": [{"id": "doc", "selector": {"kind": "domain_object", "type": "yaml.decode",
                     "component": "dep", "context": "op"}}, {"id": "op", "selector": {"kind": "symbol",
                     "package": module, "names": ["Unmarshal"], "component": "dep"}}]}
        condition = {"kind": "domain_property", "support": {}, "parameters": {"subject": "doc",
                     "property": "yaml.decode.input_origin", "operator": "eq",
                     "expected": {"literal": "externally_chosen_unrestricted"}}}
        session = Session({})
        session.http_joint, session.project_ref = True, {}
        self.profile["components"][0]["name"] = module
        for status, index, expected in [("TRUE", 0, "TRUE"), ("TRUE", 1, "UNKNOWN"), ("FALSE", 0, "UNKNOWN")]:
            def check(req):
                self.assertEqual(req["bindings"][1]["selector"]["index"], 0)
                return {"status": status, "basis": {"code": "http_argument_identity", "reason": "fixture",
                        "http_path": {"byte_relation": "identity", "argument_index": index}}}
            session.check_request = check
            row = {"request_id": "test"}
            observe_yaml_input(self.profile, scenario, condition, row, session)
            self.assertEqual(row["value"], expected)
