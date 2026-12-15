"""Typed object/property contracts, scoped absence and conservative unsupported results."""
import copy
import json
from pathlib import Path
import subprocess
import sys
import tempfile
from types import SimpleNamespace
import unittest

from postsca.engine import evaluate_scenario, scenario_sufficiency
from postsca.domain_predicates import validate_domain_object, validate_domain_property
from postsca.go_profile_review import CURRENT_GO_PAIR, resource_pair_for
from postsca.planner import _observe_condition
from postsca.profile_resources import load_resources
from postsca.profile_validation import validate_profile
from postsca.scoped_facts import condition_row, build_fact_ledger, invariant_facts
from tests.test_source_stated_runtime import GO, ROOT


FIXTURE = ROOT / "tests/fixtures/planner-any"


def document():
    profile = json.loads((FIXTURE / "profiles/alternatives/1.json").read_bytes())
    profile.update(schema_version="0.4.7", catalog_version="0.3.6",
                   **{"$schema": "urn:vkr:cve-profile:schema:0.4.7"})
    for scenario in profile["scenarios"]:
        operation = scenario["conditions"][0]
        scenario["bindings"].append({
            "id": "exchange", "kind": "object", "description": "One exchange in the scope of the call.",
            "selector": {"kind": "domain_object", "type": "web.http.exchange", "context": "target"}})
        condition = {"id": "uses_http2", "kind": "domain_property", "parameters": {
            "subject": "exchange", "property": "web.http.version", "operator": "eq", "expected": {"literal": "http2"}},
            "manual_question": "Is HTTP/2 negotiated for this exchange?", "support": copy.deepcopy(operation["support"])}
        scenario["conditions"] = [operation, condition]
        scenario["logic"] = {"all": [{"condition": operation["id"]}, {"condition": condition["id"]}]}
    return profile


class DomainPredicateTests(unittest.TestCase):
    def test_manual_observation_needs_project_evidence_and_preserves_other_exclusions(self):
        profile = document()
        schema, catalog = "0.4.24", "0.3.21"
        profile.update(schema_version=schema, catalog_version=catalog,
                       **{"$schema": f"urn:vkr:cve-profile:schema:{schema}"})
        scenario = profile["scenarios"][0]
        automatic, manual = scenario["conditions"]
        self.assertEqual(scenario_sufficiency(profile, scenario["id"])["status"], "unverified")
        manual.update(kind="manual_observation",
                      parameters={"subject": "exchange", "fact": "This exchange uses the selected client configuration."},
                      manual_question="Which client configuration is active on this exchange?")
        manual["support"]["basis"] = "stated"
        manual["support"]["evidence"][0]["locator"] = "fragment:fixture_1"
        self.assertEqual(validate_profile(profile), [])
        row = condition_row(manual, 1, "/scenarios/0", "target", "snapshot")
        self.assertEqual((row["value"], row["basis"]["code"]), ("UNKNOWN", "manual_observation_missing"))
        for alleged in ("TRUE", "FALSE"):
            facts = {automatic["id"]: "TRUE", manual["id"]: alleged}
            result = evaluate_scenario(scenario, [{"facts": facts, "joint_feasibility": "TRUE"}],
                                       applicability="TRUE", search_complete=True, states_complete=True,
                                       positive_sufficiency={"status": "passed"})
            self.assertEqual(result["verdict"], "UNKNOWN")
            self.assertEqual(result["candidates"][0]["logic"], "UNKNOWN")
            self.assertIn(manual["id"], result["candidates"][0]["unresolved"]["conditions"])
        proven_absence = {automatic["id"]: {"value":"FALSE", "proof_ref":"fixture/build"}}
        self.assertEqual(evaluate_scenario(scenario, [], applicability="TRUE",
                                          invariant_facts=proven_absence)["verdict"], "EXCLUDED")
        old_schema, old_catalog = "0.4.23", "0.3.20"
        profile.update(schema_version=old_schema, catalog_version=old_catalog,
                       **{"$schema": f"urn:vkr:cve-profile:schema:{old_schema}"})
        self.assertTrue(validate_profile(profile))
        self.assertIsNone(scenario_sufficiency(profile, scenario["id"]))
        self.assertEqual(resource_pair_for({"cve": "CVE-2099-0101"}, profile), (old_schema, old_catalog))

    def test_passive_observations_are_versioned_and_scoped(self):
        schema, catalog = CURRENT_GO_PAIR
        profile = document()
        profile.update(schema_version=schema, catalog_version=catalog,
                       **{"$schema": f"urn:vkr:cve-profile:schema:{schema}"})
        profile["coverage"].update(mode="complete_for_component_scope", known_gaps=[])
        for object_type, property_name, literal in [
            ("web.http.exchange", "web.http.version", "http3"),
            ("web.http.exchange", "web.http.message_part_processed", "request_trailers"),
            ("web.http.connection", "web.http.application_data_received", True),
            ("archive.operation", "archive.operation.action", "inspect"),
            ("archive.operation", "archive.operation.phase", "destination_preparation"),
            ("archive.operation", "go.operation.implementation_module", profile["components"][0]["name"]),
            ("system.resource_detection", "go.operation.implementation_module", profile["components"][0]["name"]),
            ("authorization.policy_processing", "go.operation.implementation_module", profile["components"][0]["name"]),
            ("system.resource_detection", "system.resource_detection.provider", "external_tool"),
            ("authorization.policy_processing", "authorization.policy_processing.phase", "request_enforcement"),
        ]:
            with self.subTest(property=property_name):
                candidate = copy.deepcopy(profile)
                scenario = candidate["scenarios"][0]
                scenario["bindings"].append({"id": "runtime", "kind": "context", "description": "Runtime context.",
                                             "selector": {"kind": "root_context", "name": "runtime"}})
                scenario["bindings"][-2]["selector"].update(type=object_type, context="runtime")
                leaf = scenario["conditions"][1]
                leaf["parameters"].update(property=property_name, expected={"literal": literal})
                self.assertEqual(validate_profile(candidate), [])
                result = condition_row(leaf, 0, "", "target", "snapshot")
                self.assertEqual((result["value"], result["basis"]["code"]),
                                 ("UNKNOWN", "predicate_handler_unavailable"))
                leaf["parameters"]["subject"] = "target"
                self.assertIn("DOMAIN_SUBJECT", {issue["code"] for issue in validate_profile(candidate)})
        _, archived = load_resources("0.4.20", "0.3.17")
        self.assertNotIn("http3", archived["domain_properties"]["web.http.version"]["values"])
        self.assertNotIn("archive.operation.action", archived["domain_properties"])
        _, previous = load_resources("0.4.21", "0.3.18")
        self.assertNotIn("archive.operation.phase", previous["domain_properties"])
        _, phase_catalog = load_resources("0.4.22", "0.3.19")
        self.assertNotIn("go.operation.implementation_module", phase_catalog["domain_properties"])

    def test_http_implementation_module_is_scoped_to_one_observed_object(self):
        profile = document()
        schema, catalog = CURRENT_GO_PAIR
        profile.update(schema_version=schema, catalog_version=catalog,
                       **{"$schema": f"urn:vkr:cve-profile:schema:{schema}"})
        profile["coverage"].update(mode="complete_for_component_scope", known_gaps=[])
        scenario = profile["scenarios"][0]
        condition = scenario["conditions"][1]
        condition["parameters"].update(property="web.http.implementation_module",
                                       expected={"literal": profile["components"][0]["name"]})
        self.assertEqual(validate_profile(profile), [])
        fact = condition_row(condition, 0, "", "target", "snapshot")
        self.assertEqual((fact["value"], fact["basis"]["code"]), ("UNKNOWN", "predicate_handler_unavailable"))
        for change, error in [
            ({"subject": "target"}, "DOMAIN_SUBJECT"),
            ({"operator": "ne"}, "DOMAIN_OPERATOR"),
            ({"expected": {"literal": "other.example/module"}}, "DOMAIN_MODULE_SCOPE"),
            ({"expected": {"literal": True}}, "DOMAIN_LITERAL"),
        ]:
            with self.subTest(change=change):
                candidate = copy.deepcopy(profile)
                candidate["scenarios"][0]["conditions"][1]["parameters"].update(change)
                self.assertIn(error, {issue["code"] for issue in validate_profile(candidate)})
        _, previous = load_resources("0.4.17", "0.3.16")
        self.assertNotIn("web.http.implementation_module", previous["domain_properties"])

    def test_effective_policy_is_scoped_to_one_operation(self):
        pair = ("0.4.17", "0.3.16")
        _, catalog = load_resources(*pair)
        _, older = load_resources("0.4.16", "0.3.15")
        property_name = "authorization.policy.action"
        self.assertNotIn(property_name, older["domain_properties"])
        profile = document()
        profile.update(schema_version=pair[0], catalog_version=pair[1],
                       **{"$schema": f"urn:vkr:cve-profile:schema:{pair[0]}"})
        scenario = profile["scenarios"][0]
        policy = {"id": "policy", "kind": "object", "description": "Policy consulted by the selected check.",
                  "selector": {"kind": "domain_object", "type": "authorization.effective_policy",
                               "context": "check_request"}}
        scenario["bindings"] += [policy, {"id": "check_request", "kind": "operation",
                                         "description": "One request authorization check.",
                                         "selector": {"kind": "role", "role": "authorization.request_check"}},
                                 {"id": "runtime", "kind": "context", "description": "Runtime context.",
                                  "selector": {"kind": "root_context", "name": "runtime"}}]
        condition = scenario["conditions"][1]
        condition["parameters"].update(subject="policy", property=property_name,
                                       expected={"literal": "deny"})
        self.assertEqual(validate_profile(profile), [])
        row = condition_row(condition, 0, "", "check_request", "snapshot")
        self.assertEqual((row["value"], row["basis"]["code"]), ("UNKNOWN", "predicate_handler_unavailable"))
        policy["selector"]["context"] = "runtime"
        self.assertIn("DOMAIN_CONTEXT", {e["code"] for e in validate_profile(profile)})
        policy["selector"]["context"] = "check_request"
        condition["parameters"]["expected"] = {"literal": "anything"}
        self.assertIn("DOMAIN_LITERAL", {e["code"] for e in validate_profile(profile)})

    def test_module_observations_preserve_scope_literal_type_and_unknown(self):
        older = ("0.4.15", "0.3.14")
        _, old = load_resources(*older)
        schema, current = load_resources("0.4.16", "0.3.15")
        self.assertEqual(schema["properties"]["schema_version"]["const"], "0.4.16")
        self.assertEqual(resource_pair_for({"cve": "CVE-2099-0001"},
                         dict(zip(("schema_version", "catalog_version"), older))), older)
        self.assertTrue(old["domain_properties"].items() <= current["domain_properties"].items())
        modules = {"yaml": {"ecosystem": "Go", "name": "gopkg.in/yaml.v2"}}
        bindings = {"runtime": {"selector": {"kind": "root_context", "name": "runtime"}},
                    "call": {"selector": {"kind": "symbol", "component": "yaml", "package": "other/pkg"}}}
        obj = {"kind": "object", "selector": {"kind": "domain_object", "type": "yaml.decode",
                                              "component": "yaml", "context": "runtime"}}
        bindings["input"] = obj
        errors = []
        record = lambda code, *_: errors.append(code)
        validate_domain_object(obj, [], current, bindings, modules, record)
        self.assertEqual(errors, [])
        obj["selector"]["context"] = "call"
        validate_domain_object(obj, [], current, bindings, modules, record)
        self.assertIn("DOMAIN_OPERATION", errors)
        obj["selector"].pop("component")
        validate_domain_object(obj, [], current, bindings, modules, record)
        self.assertIn("DOMAIN_COMPONENT", errors)
        for value, expected in [("reader", []), ("imagined", ["DOMAIN_LITERAL"]), (False, ["DOMAIN_LITERAL"])]:
            errors.clear()
            params = {"subject": "input", "property": "yaml.decode.input_form", "operator": "eq",
                      "expected": {"literal": value}}
            validate_domain_property(params, [], current, bindings, record)
            self.assertEqual(errors, expected)
        condition = {"id": "document", "kind": "domain_property", "parameters": params, "support": {"evidence": []}}
        condition["parameters"]["expected"] = {"literal": "reader"}
        row = condition_row(condition, 0, "", "check", "snapshot")
        self.assertEqual((row["value"], row["basis"]["code"]), ("UNKNOWN", "predicate_handler_unavailable"))

    def test_fixed_width_dictionary_observation_has_its_own_contract(self):
        old_pair = ("0.4.14", "0.3.13")
        _, old = load_resources(*old_pair)
        _, current = load_resources("0.4.15", "0.3.14")
        old_properties = old["domain_properties"]
        new_properties = current["domain_properties"]
        prop = "compression.dictionary.repeat_index_fits_int64"
        self.assertEqual(new_properties.keys() - old_properties.keys(), {prop})
        self.assertTrue(all(new_properties[k] == v for k, v in old_properties.items()))
        self.assertEqual(new_properties[prop]["object_types"], ["compression.dictionary_result"])
        self.assertEqual(new_properties[prop]["value_type"], "boolean")
        self.assertEqual(resource_pair_for({"cve": "CVE-2099-0001"},
                         dict(zip(("schema_version", "catalog_version"), old_pair))), old_pair)

    def test_dictionary_and_connection_observations_are_scoped_and_versioned(self):
        _, previous = load_resources("0.4.13", "0.3.12")
        _, current = load_resources("0.4.14", "0.3.13")
        added = current["domain_properties"].keys() - previous["domain_properties"].keys()
        self.assertEqual(len(added), 5)
        for prop in sorted(added):
            subject = "ssh.connection" if prop.startswith("ssh.") else "compression.dictionary_result"
            condition = document()["scenarios"][0]["conditions"][1]
            params = condition["parameters"]
            params.update(subject="instance", property=prop, expected={"literal": True})
            for owner, expected in ((subject, []), ("web.http.exchange", ["DOMAIN_SUBJECT"])):
                with self.subTest(prop=prop, owner=owner):
                    errors = []
                    bindings = {"instance": {"selector": {"kind": "domain_object", "type": owner}}}
                    validate_domain_property(params, [], current, bindings, lambda code, *_: errors.append(code))
                    self.assertEqual(errors, expected)
            result = condition_row(condition, 0, "", "check", "snapshot")
            self.assertEqual((result["value"], result["basis"]["code"]), ("UNKNOWN", "predicate_handler_unavailable"))

    def test_mapping_write_fit_is_distinct_from_whole_transform_capacity(self):
        prop = "web.text.mapping_emission_fits_remaining_destination"
        _, preceding = load_resources("0.4.9", "0.3.8")
        _, latest = load_resources("0.4.10", "0.3.9")
        self.assertNotIn(prop, preceding["domain_properties"])
        self.assertEqual({k: v for k, v in latest["domain_properties"].items() if k != prop},
                         preceding["domain_properties"])
        condition = document()["scenarios"][0]["conditions"][1]
        bindings = {"input": {"selector": {"kind": "domain_object", "type": "web.text.input"}}}
        parameters = condition["parameters"]
        parameters.update(property=prop, subject="input")
        for literal, expected_errors in [(True, []), (False, []), (1, ["DOMAIN_LITERAL"]), ("below", ["DOMAIN_LITERAL"])]:
            with self.subTest(literal=literal):
                errors = []
                parameters["expected"] = {"literal": literal}
                validate_domain_property(parameters, [], latest, bindings, lambda code, *_: errors.append(code))
                self.assertEqual(errors, expected_errors)
                if not errors:
                    row = condition_row(condition, 0, "", "check", "snapshot")
                    self.assertEqual((row["value"], row["basis"]["code"]), ("UNKNOWN", "predicate_handler_unavailable"))
        bindings["input"]["selector"]["type"] = "web.http.exchange"
        parameters.update(expected={"literal": False}, operator="ge")
        errors = []
        validate_domain_property(parameters, [], latest, bindings, lambda code, *_: errors.append(code))
        self.assertEqual(errors, ["DOMAIN_SUBJECT", "DOMAIN_OPERATOR"])

    def test_ssh_and_http_contracts_preserve_old_catalog_and_require_observations(self):
        _, old = load_resources("0.4.8", "0.3.7")
        _, new = load_resources("0.4.9", "0.3.8")
        cases = [
            ("ssh.key.algorithm_family", "ssh.public_key_verification", ["rsa", "dsa", "other"], [True, "unspecified"]),
            ("ssh.channel.peer_message_count", "ssh.channel", [0, 1], [-1, False, 1.5, "1"]),
            ("ssh.channel.ingress_wait_blocks_dispatch", "ssh.channel", [True, False], [0]),
            ("ssh.channel_io.length_comparison", "ssh.channel_io",
             ["may_narrow_input_length", "preserves_input_length"], ["other"]),
            ("ssh.channel_io.input_length_preserved", "ssh.channel_io", [True, False], ["false"]),
            ("ssh.queue.retention_across_peer_wait", "ssh.key_exchange_queue", [True, False], [0]),
            ("ssh.auth_callback.field", "ssh.auth_callback_return", ["no_client_auth", "gssapi_allow_login"], ["unused"]),
        ]
        for name in ("header_cache_accounts_key_bytes", "handler_limit_counts_running",
                     "excess_header_processing_bounded", "trailer_entries_count_toward_header_limits"):
            cases.append(("web.http." + name, "web.http.exchange", [True, False], [1]))
        for name in ("header_write_makes_progress", "initial_window_update_visits_each_stream"):
            cases.append(("web.http." + name, "web.http.connection", [True, False], [1]))

        def issues(catalog, owner, prop, operator, literal):
            params = {"subject": "instance", "property": prop, "operator": operator, "expected": {"literal": literal}}
            bindings = {"instance": {"selector": {"kind": "domain_object", "type": owner}}}
            errors = []
            validate_domain_property(params, [], catalog, bindings, lambda code, *_: errors.append(code))
            return errors

        condition = document()["scenarios"][0]["conditions"][1]
        for prop, owner, valid, invalid in cases:
            with self.subTest(property=prop):
                for literal in valid:
                    old_error = "DOMAIN_LITERAL" if prop == "ssh.auth_callback.field" else "DOMAIN_PROPERTY"
                    self.assertEqual(issues(old, owner, prop, "eq", literal), [old_error])
                    self.assertEqual(issues(new, owner, prop, "eq", literal), [])
                    condition["parameters"].update(subject="instance", property=prop, expected={"literal": literal})
                    row = condition_row(condition, 0, "", "check", "snapshot")
                    self.assertEqual((row["value"], row["basis"]["code"]), ("UNKNOWN", "predicate_handler_unavailable"))
                for literal in invalid:
                    self.assertEqual(issues(new, owner, prop, "eq", literal), ["DOMAIN_LITERAL"])
                self.assertEqual(issues(new, "web.text.input", prop, "eq", valid[0]), ["DOMAIN_SUBJECT"])
        self.assertEqual(issues(new, "ssh.channel", "ssh.channel.peer_message_count", "ge", 0), [])
        self.assertEqual(issues(new, "ssh.channel_io", "ssh.channel_io.input_length_preserved", "ge", True),
                         ["DOMAIN_OPERATOR"])
        self.assertEqual(issues(new, "ssh.auth_callback_return", "ssh.auth_callback.field", "eq", "password"), [])

    def test_catalog_additions_are_closed_and_select_only_the_declared_objects(self):
        previous, current = ("0.4.7", "0.3.6"), ("0.4.8", "0.3.7")
        for target in ({"cve":"CVE-2099-0001"}, {"id":"GO-2099-0001"}, {"id":"GHSA-2345-6789-cfgh"}):
            self.assertEqual(resource_pair_for(target), CURRENT_GO_PAIR)
            for pair in (previous, current):
                self.assertEqual(resource_pair_for(target, dict(zip(("schema_version","catalog_version"),pair))), pair)
        cases = [
            ("web.html.surrounding_content", "web.html.node", "foreign"),
            ("web.html.literal_children_decision", "web.html.node", "literal_text"),
            ("web.http.body_limit_crossed", "web.http.exchange", True),
            ("web.jws.partition_bound", "web.token.parse", "fixed"),
        ]
        for name, owner, literal in cases:
            for pair in (previous,current):
                with self.subTest(name=name, pair=pair):
                    _, catalog=load_resources(*pair)
                    condition=copy.deepcopy(document()["scenarios"][0]["conditions"][1])
                    par=condition["parameters"]
                    par.update(property=name, expected={"literal":literal})
                    bindings={"exchange":{"selector":{"kind":"domain_object","type":owner}}}
                    def check():
                        errors=[]
                        validate_domain_property(par, [], catalog, bindings, lambda code,*_:errors.append(code))
                        return errors
                    if pair==previous:
                        self.assertEqual(check(),["DOMAIN_PROPERTY"])
                        continue
                    self.assertEqual(check(),[])
                    row=condition_row(condition,0,"","check","snapshot")
                    self.assertEqual((row["value"],row["basis"]["code"]),("UNKNOWN","predicate_handler_unavailable"))
                    bindings["exchange"]["selector"]["type"]="web.text.input"
                    self.assertIn("DOMAIN_SUBJECT",check())
                    bindings["exchange"]["selector"]["type"]=owner
                    par["expected"]={"literal":"not_a_registered_value"}
                    self.assertIn("DOMAIN_LITERAL",check())

    def test_authority_fields_require_the_corresponding_operation_context(self):
        _, catalog=load_resources("0.4.8","0.3.7")
        for kind, method, field, wrong in [
            ("ssh.certchecker_user_call","Authenticate","user_authority_set","host_authority_set"),
            ("ssh.certchecker_host_call","CheckHostKey","host_authority_set","user_authority_set"),
        ]:
            with self.subTest(method=method):
                name=f"(*CertChecker).{method}"
                symbol={"kind":"symbol","component":"crypto","package":"golang.org/x/crypto/ssh","names":[name]}
                obj={"id":"instance","kind":"object","selector":{"kind":"domain_object","type":kind,"context":"op"}}
                bindings={"op":{"kind":"operation","selector":symbol},"instance":obj}
                modules={"crypto":{"name":"golang.org/x/crypto"}}
                errors=[]
                fail=lambda code,*_:errors.append(code)
                validate_domain_object(obj,[],catalog,bindings,modules,fail)
                par={"subject":"instance","property":"ssh.certchecker."+field,"operator":"eq","expected":{"literal":False}}
                validate_domain_property(par,[],catalog,bindings,fail)
                self.assertEqual(errors,[])
                par["property"]="ssh.certchecker."+wrong
                validate_domain_property(par,[],catalog,bindings,fail)
                symbol["names"]=["(*CertChecker).OtherMethod"]
                validate_domain_object(obj,[],catalog,bindings,modules,fail)
                self.assertEqual(errors,["DOMAIN_SUBJECT","DOMAIN_OPERATION"])

    def test_finite_contract_and_compatible_context(self):
        profile = document()
        self.assertEqual(validate_profile(profile), [])
        for where, change, code in [
            ("parameters", {"expected": {"literal": "The source says this can happen."}}, "DOMAIN_LITERAL"),
            ("parameters", {"expected": {"literal": True}}, "DOMAIN_LITERAL"),
            ("parameters", {"operator": "lt"}, "DOMAIN_OPERATOR"),
            ("parameters", {"property": "arbitrary.claim"}, "DOMAIN_PROPERTY"),
            ("parameters", {"subject": "target"}, "DOMAIN_SUBJECT"),
            ("selector", {"type": "arbitrary.entity"}, "DOMAIN_OBJECT_TYPE"),
            ("selector", {"type": "web.unix.access"}, "DOMAIN_OPERATION"),
        ]:
            with self.subTest(change=change):
                candidate = copy.deepcopy(profile)
                scenario = candidate["scenarios"][0]
                target = scenario["conditions"][1]["parameters"] if where == "parameters" else scenario["bindings"][-1]["selector"]
                target.update(change)
                self.assertIn(code, [issue["code"] for issue in validate_profile(candidate)])
        # A catalogued shape cannot be smuggled through a universal argument.
        profile["scenarios"][0]["conditions"][1]["parameters"]["statement"] = "prose"
        self.assertTrue(validate_profile(profile))

    def test_no_handler_cannot_acquire_a_truth_value_from_source_or_candidate(self):
        scenario = document()["scenarios"][0]
        leaf = scenario["conditions"][1]
        scenario["logic"] = {"not": {"condition": leaf["id"]}}
        scenario["conditions"] = [leaf]
        for value in ("TRUE", "FALSE"):
            facts = {leaf["id"]: {"value": value, "proof_ref": "/somewhere"}}
            result = evaluate_scenario(scenario, [{"facts": facts, "joint_feasibility": "TRUE"}], applicability="TRUE",
                                       invariant_facts=facts, search_complete=True, states_complete=True)
            self.assertEqual(result["verdict"], "UNKNOWN")
            self.assertEqual(result["candidates"][0]["facts"][leaf["id"]]["value"], "UNKNOWN")

    def test_enum_value_belongs_to_the_specific_object(self):
        profile = document()
        scenario = profile["scenarios"][0]
        selector = scenario["bindings"][-1]["selector"]
        params = scenario["conditions"][-1]["parameters"]
        for prop, typ, value, valid in [
                ("web.processing.action", "web.dns.record", "parse_dns", True),
                ("web.processing.action", "web.dns.record", "convert_unicode", False),
                ("web.processing.action", "web.host.conversion", "convert_unicode", True),
                ("web.http.endpoint_role", "web.http.connection", "reverse_proxy", False),
                ("web.http.endpoint_role", "web.http.exchange", "reverse_proxy", True)]:
            with self.subTest(prop=prop, typ=typ, value=value):
                selector["type"] = typ
                params.update(property=prop, expected={"literal": value})
                errors = validate_profile(profile)
                self.assertEqual([e["code"] for e in errors], [] if valid else ["DOMAIN_LITERAL"])

    def test_goos_uses_exact_build_snapshot(self):
        profile = document()
        scenario = profile["scenarios"][0]
        scenario["bindings"].append({"id": "build", "kind": "context", "selector": {
            "kind": "root_context", "name": "build"}, "description": "Selected target build"})
        condition = scenario["conditions"][1]
        condition.update(kind="environment", parameters={"feature": "go.build.os", "subject": "build", "at": "build",
                         "operator": "eq", "expected": {"literal": "windows"}})
        self.assertEqual(validate_profile(profile), [])
        for actual, pair in [("linux", ("FALSE", "build_goos_known")), ("windows", ("TRUE", "build_goos_known")),
                             (None, ("UNKNOWN", "build_goos_unavailable")), ("unrecognized", ("UNKNOWN", "build_goos_unavailable"))]:
            with self.subTest(actual=actual):
                session = SimpleNamespace(runner=SimpleNamespace(config={"GOOS": actual}),
                                          snapshot_id="our-build", project_ref={})
                row = condition_row(condition, 1, "", "request", session.snapshot_id)
                _observe_condition(profile, scenario, condition, row, {}, session)
                self.assertEqual((row["value"], row["basis"]["code"]), pair)
                ledger = build_fact_ledger(scenario, {"condition_results": [row]}, finding_index=0, scenario_index=0,
                                           snapshot_id=session.snapshot_id)
                self.assertEqual(invariant_facts(ledger)[condition["id"]]["value"], pair[0])

    def test_stdlib_symbol_is_precise_and_remains_unknown_without_owner_handler(self):
        profile = document()
        component = profile["components"][0]
        component["name"] = "stdlib"
        component.pop("purl", None)
        scenario = profile["scenarios"][0]
        profile["scenarios"] = [scenario]
        scenario["bindings"][0]["selector"].update(package="strings", names=["TrimSpace"])
        self.assertEqual(validate_profile(profile), [])
        condition = scenario["conditions"][0]
        row = condition_row(condition, 0, "", "request", "sha256:" + "a" * 64)
        session = SimpleNamespace(snapshot_id=row["snapshot_id"], project_ref={"directory": ".", "package": ".", "tags": []})
        _observe_condition(profile, scenario, condition, row, {}, session)
        self.assertEqual((row["value"], row["basis"]["code"]), ("UNKNOWN", "go_pseudo_module_symbol_unhandled"))

    @unittest.skipUnless(GO, "Go is required for the mixed typed condition CLI control")
    def test_mixed_operation_and_unknown_domain_predicate_in_ordinary_analyze(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            store = root / "profiles"
            (store / "alternatives").mkdir(parents=True)
            (store / "index.json").write_bytes((FIXTURE / "profiles/index.json").read_bytes())
            (store / "alternatives/1.json").write_text(json.dumps(document()), encoding="utf-8")
            out = root / "analysis.json"
            command = [sys.executable, "-B", "-m", "postsca", "analyze", "--project", str(FIXTURE / "app"),
                       "--profiles", str(store), "--sca", str(FIXTURE / "input.cdx.json"), "--sca-format", "cyclonedx-json",
                       "--go", str(GO), "--out", str(out)]
            result = subprocess.run(command, cwd=ROOT, capture_output=True, timeout=240)
            self.assertEqual(result.returncode, 0, result.stderr)
            finding, = json.loads(out.read_bytes())["analysis"]["findings"]
            present, absent = finding["scenarios"]
            self.assertEqual((present["verdict"], absent["verdict"]), ("UNKNOWN", "EXCLUDED"))
            for scenario, observed in [(present, "TRUE"), (absent, "FALSE")]:
                operation, domain = scenario["condition_results"]
                self.assertEqual(operation["value"], observed)
                if observed == "TRUE":
                    self.assertEqual((domain["value"], domain["basis"]["code"]), ("UNKNOWN", "domain_observation_missing"))
                    self.assertEqual(domain["basis"]["predicate"]["property"], "web.http.version")
                else:
                    self.assertEqual((domain["value"], domain["basis"]["code"]), ("FALSE", "domain_binding_absent"))
