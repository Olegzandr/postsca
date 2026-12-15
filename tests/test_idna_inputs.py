import copy
import unittest
from types import SimpleNamespace

from postsca.domain_observations import observe_domain_properties
from postsca.engine import evaluate_scenario
from postsca.idna_inputs import PACKAGE, MODULE, inspect_host_inputs, validate_host_input, validate_outbound_url_hosts
from postsca.reviewed_inputs import linked_input_candidates
from postsca.scoped_facts import build_fact_ledger, condition_row


class StaticHostInputTests(unittest.TestCase):
    def setUp(self):
        self.profile = {"profile_id": "test-host-input", "revision": 1,
                        "components": [{"id": "lib", "name": MODULE}], "schema_version": "0.4.25",
                        "catalog_version": "0.3.21"}
        self.site = {"file": "reader.go", "function": "demo.Read", "line": 5, "column": 11,
                     "sha256": "a" * 64, "detail": "linked call"}
        self.receipt = {"operation": [MODULE, PACKAGE, "ToASCII"], "site": self.site,
                        "host_input": {"origin": "parameter", "parameter": 0, "evidence": [dict(self.site)],
                                       "entry": {"text": "example.test", "evidence": [dict(self.site)]}}}
        record = {"name": "Go"}
        self.session = SimpleNamespace(snapshot_id="S", executable_operations_supported=True,
                record=record, runner=SimpleNamespace(commands=[record]),
                executable_scope=lambda: {"elf_sha256": "f" * 64, "inline_calls": [self.receipt]})
        self.scenario = {"id": "convert", "bindings": [
            {"id": "op", "selector": {"kind": "symbol", "component": "lib", "package": PACKAGE, "names": ["ToASCII"]}},
            {"id": "label", "selector": {"kind": "domain_object", "type": "web.host.conversion", "context": "op"}}],
            "conditions": [{"id": "call", "kind": "operation", "parameters": {"subject": "op", "state": "present"}},
                *[{"id": ident, "kind": "domain_property", "parameters": {"subject": "label", "property": prop,
                    "operator": "eq", "expected": {"literal": value}}} for ident, prop, value in (
                    ("encoding", "web.idna.label_encoding", "literal"), ("repertoire", "web.idna.decoded_character_set", "ascii_only"))]],
            "logic": {"all": [{"condition": name} for name in ("call", "encoding", "repertoire")]}}
        for condition in self.scenario["conditions"]:
            condition["support"] = {"basis": "stated", "evidence": []}

    def analyze(self, site=None):
        rows = [condition_row(c, i, "/scenarios/0", f"condition-{i}", "S")
                for i, c in enumerate(self.scenario["conditions"])]
        rows[0].update(selected_handler="operation.present", status="TRUE", value="TRUE", completion="completed",
                       operation_binding="op", basis={"code": "typed_call_present", "evidence": [site or self.site]})
        frames = inspect_host_inputs(self.profile, self.scenario, rows, self.session)
        observe_domain_properties(self.profile, self.scenario, rows, self.session, frames)
        ledger = build_fact_ledger(self.scenario, {"condition_results": rows}, finding_index=0, scenario_index=0, snapshot_id="S")
        candidates = list(linked_input_candidates(ledger, frames, self.scenario["logic"]))
        result = evaluate_scenario(self.scenario, candidates, applicability="TRUE", positive_sufficiency={"status": "passed"},
                                   joint_observations=ledger["joint_observations"])
        return result["verdict"], rows

    def test_constant_on_one_linked_entry(self):
        self.assertTrue(validate_host_input(self.receipt))
        verdict, rows = self.analyze()
        self.assertEqual(verdict, "EXPLOITATION_POSSIBLE")
        self.assertEqual(rows[1]["basis"]["object_observations"][0]["proof"]["kind"], "static_call_input")
        self.assertEqual(self.analyze({**self.site, "column": 99})[0], "UNKNOWN")
        changed = copy.deepcopy(self.receipt)
        changed["host_input"]["entry"]["evidence"][-1]["column"] = 99
        self.assertFalse(validate_host_input(changed))

    def test_argument_origin_only(self):
        del self.receipt["host_input"]["entry"]
        self.receipt["host_input"]["direct_at_caller_entry"] = True
        verdict, rows = self.analyze()
        self.assertEqual(verdict, "UNKNOWN")
        self.assertEqual(rows[2]["static_input_sources"][0]["admission"], "unresolved")
        self.assertEqual(rows[1]["value"], "UNKNOWN")

    def test_host_port_fallback_is_local_provenance(self):
        steps = [{**self.site, "line": 2}, {**self.site, "line": 3}]
        self.receipt["host_input"] = {
            "origin": "expression", "evidence": [dict(self.site)],
            "authority_source": {"parameter": 1, "evidence": steps},
        }
        self.assertTrue(validate_host_input(self.receipt))
        verdict, rows = self.analyze()
        self.assertEqual(verdict, "UNKNOWN")
        proof = rows[1]["static_input_sources"][0]
        self.assertEqual(proof["admission"], "unresolved")
        self.assertEqual(proof["local_input_path"]["parameter"], 1)
        self.assertEqual(proof["local_input_path"]["operation"], "net.SplitHostPort")
        self.assertTrue(proof["local_input_path"]["proof_ref"].endswith("/host_input/authority_source"))
        self.assertIn("host/port parameter", rows[1]["basis"]["reason"])
        for bad_step in ({"function": "demo.Other"}, {"sha256": "b" * 64},
                         {"line": 1}, {"line": 6}, {"column": None}):
            with self.subTest(bad_step=bad_step):
                bad = copy.deepcopy(self.receipt)
                bad["host_input"]["authority_source"]["evidence"][1].update(bad_step)
                self.assertFalse(validate_host_input(bad))
        self.receipt["host_input"]["parameter"] = 1
        self.assertFalse(validate_host_input(self.receipt))

    def test_request_host_receipts_remain_scoped_to_their_own_calls(self):
        copy_site = {**self.site, "function": "demo.Submit", "line": 2}
        submit_site = {**copy_site, "line": 3}
        string_site = {**submit_site, "column": 20}
        submission = {"parameter": 0, "field": "Endpoint", "client_method": "Post",
                      "copy_site": copy_site, "url_site": string_site, "submit_site": submit_site,
                      "changed_fields": ["RawQuery"]}
        self.assertTrue(validate_outbound_url_hosts([submission]))
        for changes in ({"changed_fields": ["Host"]}, {"parameter": False},
                        {"url_site": {**string_site, "function": "demo.Other"}}, {"url_site": copy_site}):
            with self.subTest(changes=changes):
                self.assertFalse(validate_outbound_url_hosts([{**submission, **changes}]))
        helper = {**self.site, "function": "demo.Dispatch"}
        caller = {"field": "http.Request.URL.Host", "call_site": helper, "field_site": {**helper, "column": 15}}
        authority = {"parameter": 0, "evidence": [{**self.site, "line": 1}, {**self.site, "line": 3}],
                     "request_host_callers": [caller]}
        self.receipt["host_input"] = {"origin": "expression", "evidence": [dict(self.site)], "authority_source": authority}
        self.assertTrue(validate_host_input(self.receipt))
        caller["parameter_host_preserved"] = True
        self.assertTrue(validate_host_input(self.receipt))
        self.session.executable_scope = lambda: {"elf_sha256": "f" * 64, "inline_calls": [self.receipt],
                                                 "outbound_url_hosts": [submission]}
        verdict, rows = self.analyze()
        self.assertEqual(verdict, "UNKNOWN")
        proof = rows[1]["static_input_sources"][0]
        self.assertEqual(proof["admission"], "unresolved")
        self.assertEqual(proof["local_input_path"]["request_host_callers"][0]["field"], "http.Request.URL.Host")
        self.assertIs(proof["local_input_path"]["request_host_callers"][0]["parameter_host_preserved"], True)
        self.assertIn("HTTP request", rows[1]["basis"]["reason"])
        for changes in ({"field": "URL.Path"}, {"field_site": copy_site}, {"call_site": caller["field_site"]},
                        {"parameter_host_preserved": False}, {"parameter_host_preserved": 1}):
            with self.subTest(changes=changes):
                authority["request_host_callers"] = [{**caller, **changes}]
                self.assertFalse(validate_host_input(self.receipt))

    def test_conditional_suffix_is_bound_to_the_producer_and_consumer(self):
        source = self.receipt["host_input"]
        del source["entry"]
        producer = {**self.site, "function": "demo.Fields", "line": 2}
        projection = {"kind": "suffix_after_last_byte_or_empty", "delimiter_byte": ord("|"),
                      "evidence": [producer, {**producer, "line": 3}],
                      "nonempty_fields_path": {"error_index": 2, "return_site": {**producer, "line": 4},
                                               "consumer_site": dict(self.site)}}
        source.update(origin="call_result", producer="demo.Fields", result_index=1, projection=projection,
                      evidence=[self.site, {**self.site, "line": 3}])
        self.assertTrue(validate_host_input(self.receipt))
        verdict, rows = self.analyze()
        self.assertEqual(verdict, "UNKNOWN")
        proof = rows[1]["static_input_sources"][0]
        self.assertEqual(proof["admission"], "unresolved")
        self.assertEqual(proof["local_input_path"]["result"], "unchanged_suffix_reaches_call")
        self.assertTrue(proof["local_input_path"]["proof_ref"].endswith("/projection/nonempty_fields_path"))
        source["entry"] = {"text": "example.test", "evidence": [dict(self.site)]}
        self.assertEqual(self.analyze()[0], "EXPLOITATION_POSSIBLE")
        path = projection["nonempty_fields_path"]
        for field, value in (("error_index", 1), ("consumer_site", {**self.site, "column": 12}),
                             ("return_site", {**producer, "function": "demo.Other"})):
            with self.subTest(field=field):
                old = path[field]
                path[field] = value
                self.assertFalse(validate_host_input(self.receipt))
                path[field] = old

    def test_parser_rules_are_evidence_for_one_caller(self):
        source = self.receipt["host_input"]
        del source["entry"]
        caller = {**self.site, "file": "config.go", "function": "demo.Fields"}
        rule = {"kind": "delimited_field", "separator": ",", "skip_empty": True,
                "trim_prefix": ".", "line_parameter": 0,
                "framing": {"prefix": "(", "end": ")", "source_parameter": 0},
                "evidence": [dict(caller)]}
        source["project_callers"] = [{"site": caller, "input_rules": [rule]}]
        self.assertTrue(validate_host_input(self.receipt))
        verdict, rows = self.analyze()
        self.assertEqual(verdict, "UNKNOWN")
        for row in rows[1:]:
            [report] = row["static_input_sources"]
            [local] = report["input_filters"]
            self.assertEqual(local["kind"], "delimited_field")
            self.assertEqual(local["coverage"], "local_filter")
            self.assertTrue(local["proof_ref"].endswith("/project_callers/0/input_rules/0"))
            self.assertEqual(report["admission"], "unresolved")
            self.assertFalse(row["basis"].get("object_observations"))
        rule["evidence"][0] = dict(self.site)
        self.assertFalse(validate_host_input(self.receipt))
        rule["evidence"][0] = dict(caller)
        rule["framing"]["source_parameter"] = 1
        self.assertFalse(validate_host_input(self.receipt))
        self.receipt["operation"][2] = "ToUnicode"
        self.assertFalse(self.analyze()[1][1].get("static_input_sources"))

    def test_wire_filters_require_a_valid_source_and_never_classify_a_decoded_label(self):
        source = self.receipt["host_input"]
        del source["entry"]
        threshold = {"kind": "conditional_rune_limit", "when_false": "options.Extended",
                     "max_rune": 127, "evidence": [dict(self.site)]}
        mailbox = {"kind": "smtp_mailbox_domain", "callback": "Rcpt", "stop_bytes": [9, 32],
                   "evidence": [dict(self.site) for _ in range(4)]}
        source["project_callers"] = [{"site": self.site, "input_rules": [threshold, mailbox]}]
        self.assertTrue(validate_host_input(self.receipt))
        verdict, rows = self.analyze()
        self.assertEqual(verdict, "UNKNOWN")
        self.assertEqual(rows[2]["value"], "UNKNOWN")
        mailbox["stop_bytes"].reverse()
        self.assertFalse(validate_host_input(self.receipt))
        mailbox["stop_bytes"].reverse()
        threshold["max_rune"] = -1
        self.assertFalse(validate_host_input(self.receipt))

    def test_unrestricted_argument_without_a_concrete_value(self):
        entry = self.receipt["host_input"]["entry"]
        del entry["text"]
        entry["argv_index"] = 1
        self.assertTrue(validate_host_input(self.receipt))
        self.assertEqual(self.analyze()[0], "EXPLOITATION_POSSIBLE")
        self.session.context_info = {"values": []}
        self.assertEqual(self.analyze()[0], "UNKNOWN")
        entry["text"] = "example"
        self.assertFalse(validate_host_input(self.receipt))

    def test_registered_smtp_source_transfers_to_the_bound_suffix_only(self):
        source = self.receipt["host_input"]
        del source["entry"]
        def point(line):
            return {**self.site, "line": line, "function": f"demo.F{line}"}
        parser, dispatch, ctor, backend, factory, forward, site = [point(i) for i in range(10, 17)]
        producer = point(20)
        path = {"return_site": producer, "consumer_site": self.site, "error_index": 2}
        source.update(origin="call_result", producer=producer["function"], result_index=1,
                      evidence=[self.site, {**self.site, "line": 2}],
                      projection={"kind": "suffix_after_last_byte_or_empty", "delimiter_byte": 64,
                                  "evidence": [producer, producer], "nonempty_fields_path": path})
        rule = {"kind": "smtp_mailbox_domain", "callback": "Rcpt", "stop_bytes": [9, 32, 62],
                "evidence": [site, forward, dispatch, parser]}
        smtp = {"kind": "smtp_envelope_recipient", "evidence": [parser, dispatch, ctor, backend, factory, forward, site]}
        caller = {"site": site, "forwarded_parameter": 0, "input_rules": [rule], "smtp_source": smtp}
        source["project_callers"] = [caller]
        self.assertTrue(validate_host_input(self.receipt))
        verdict, rows = self.analyze()
        self.assertEqual(verdict, "EXPLOITATION_POSSIBLE")
        self.assertEqual(rows[1]["static_input_sources"][0]["input_boundary"], "smtp_envelope_recipient")
        self.session.context_info = {"values": []}
        self.assertEqual(self.analyze()[0], "UNKNOWN")
        del self.session.context_info
        self.assertEqual(self.analyze({**self.site, "column": 7})[0], "UNKNOWN")
        smtp["evidence"][-2] = {**forward, "column": 99}
        self.assertFalse(validate_host_input(self.receipt))
        self.assertEqual(self.analyze()[0], "UNKNOWN")
        del caller["smtp_source"]
        self.assertTrue(validate_host_input(self.receipt))
        self.assertEqual(self.analyze()[0], "UNKNOWN")

    def test_symbolic_class_at_the_same_call_from_a_configuration_file(self):
        source = self.receipt["host_input"]
        del source["entry"]
        source["direct_at_caller_entry"] = True
        caller = {**self.site, "line": 15, "function": "demo.Fields"}
        upstream = {"kind": "configured_text_file", "setting": "names",
                    "evidence": [dict(caller) for _ in range(8)]}
        rule = {"kind": "delimited_field", "separator": ",", "skip_empty": True,
                "trim_prefix": ".", "line_parameter": 0,
                "framing": {"prefix": "(", "end": ")", "source_parameter": 0},
                "evidence": [dict(caller)]}
        source["project_callers"] = [{"site": caller, "input_rules": [rule], "file_source": upstream}]
        self.scenario["conditions"][1]["parameters"]["expected"]["literal"] = "punycode"
        self.assertTrue(validate_host_input(self.receipt))
        verdict, rows = self.analyze()
        self.assertEqual(verdict, "EXPLOITATION_POSSIBLE")
        proof = rows[1]["static_input_sources"][0]
        self.assertEqual(proof["admission"], "filtered_input_class")
        self.assertTrue(proof["source_ref"].endswith("/project_callers/0/file_source"))
        self.assertEqual(self.analyze({**self.site, "column": 44})[0], "UNKNOWN")
        self.session.context_info = {"values": []}
        self.assertEqual(self.analyze()[0], "UNKNOWN")
        del self.session.context_info
        upstream["evidence"][-1]["column"] = 44
        self.assertFalse(validate_host_input(self.receipt))
        upstream["evidence"][-1] = dict(caller)
        rule["separator"] = "a"
        self.assertFalse(validate_host_input(self.receipt))
        self.assertEqual(self.analyze()[0], "UNKNOWN")
        del source["project_callers"][0]["file_source"]
        self.assertTrue(validate_host_input(self.receipt))
        self.assertEqual(self.analyze()[1][1]["static_input_sources"][0]
                         ["input_filters"][0]["class_filter_result"], "undetermined")

    def test_symbolic_wire_filter_alone_is_not_scope_coverage(self):
        source = self.receipt["host_input"]
        del source["entry"]
        threshold = {"kind": "conditional_rune_limit", "when_false": "o.Flag",
                     "max_rune": 127, "evidence": [dict(self.site)]}
        source["project_callers"] = [{"site": self.site, "input_rules": [threshold]}]
        self.scenario["conditions"][1]["parameters"]["expected"]["literal"] = "punycode"
        for limit, relation in [(127, "preserves_wire_alphabet"), (64, "undetermined")]:
            threshold["max_rune"] = limit
            verdict, rows = self.analyze()
            self.assertEqual(verdict, "UNKNOWN")
            self.assertEqual(rows[1]["static_input_sources"][0]["input_filters"][0]["class_filter_result"], relation)

    def test_filtered_wire_input_does_not_imply_literal_non_ascii(self):
        self.receipt["host_input"]["entry"] = {"argv_index": 1, "wire_class": "ascii_ldh_label",
                                               "evidence": [dict(self.site)]}
        self.assertTrue(validate_host_input(self.receipt))
        self.scenario["conditions"][2]["parameters"]["expected"]["literal"] = "contains_non_ascii"
        self.assertEqual(self.analyze()[0], "UNKNOWN")
        self.receipt["host_input"]["entry"]["wire_class"] = "unknown_class"
        self.assertFalse(validate_host_input(self.receipt))

    def test_labels_and_operations_do_not_combine(self):
        self.scenario["conditions"][1]["parameters"]["expected"]["literal"] = "punycode"
        # A normal international label and a separate ASCII suffix.
        self.receipt["host_input"]["entry"]["text"] = ("münchen".encode("idna").decode("ascii") + ".example")
        self.assertEqual(self.analyze()[0], "UNKNOWN")
        self.scenario["conditions"][2]["parameters"]["expected"]["literal"] = "contains_non_ascii"
        self.assertEqual(self.analyze()[0], "EXPLOITATION_POSSIBLE")
        self.receipt["operation"][2] = "ToUnicode"
        self.assertEqual(self.analyze()[0], "UNKNOWN")

    def test_gaps_and_malformed_input_stay_open(self):
        self.receipt["host_input"]["entry"]["text"] = "good..example"
        self.assertEqual(self.analyze()[0], "UNKNOWN")
        self.receipt["host_input"]["entry"]["text"] = "example"
        self.scenario["constraints"] = [{"kind": "additional_obligation"}]
        self.assertEqual(self.analyze()[0], "UNKNOWN")
