import unittest
from types import SimpleNamespace

from postsca.analysis_protocol import ProtocolError
from postsca.go_session import GoSession
from postsca.linked_methods import CHECKER_METHODS, MODULE, PACKAGE, linked_method_disproof, profile_operations


class LinkedMethodTests(unittest.TestCase):
    def setUp(self):
        self.profile = {"components": [{"id": "lib", "ecosystem": "Go", "name": MODULE}]}
        selectors = {
            "runtime": {"kind": "root_context", "name": "runtime"},
            "conn": {"kind": "domain_object", "type": "ssh.connection", "context": "runtime"},
            "check": {"kind": "domain_object", "type": "ssh.certchecker_invocation", "context": "conn"},
            "call": {"kind": "symbol", "component": "lib", "package": PACKAGE, "names": ["(*CertChecker).Authenticate"]},
        }
        self.scenario = {
            "component_refs": ["lib"], "bindings": [{"id": k, "selector": v} for k, v in selectors.items()],
            "logic": {"any": [{"condition": "execution"}, {"condition": "authority"}]},
            "conditions": [
                {"id": "execution", "kind": "operation", "support": {"basis": "derived"},
                 "parameters": {"subject": "call", "state": "executed"}},
                {"id": "authority", "kind": "domain_property", "support": {"basis": "derived"},
                 "parameters": {"subject": "check", "property": "ssh.certchecker.selected_authority_configured",
                                "operator": "eq", "expected": {"literal": False}}}]}
        self.record = {}
        self.receipt = {"absent_symbols": {PACKAGE: sorted(CHECKER_METHODS)}}
        self.session = SimpleNamespace(executable_scope_supported=True, snapshot_id="test", record=self.record,
                                       runner=SimpleNamespace(commands=[self.record]), executable_scope=lambda: self.receipt)

    def proof(self):
        return linked_method_disproof(self.profile, self.scenario, self.session)

    def test_all_methods_absent(self):
        self.assertEqual(self.proof()["cases"][0]["false_conditions"], ["execution", "authority"])

    def test_named_absence_does_not_close_broader_alternative(self):
        self.receipt["absent_symbols"][PACKAGE].remove("(*CertChecker).CheckCert")
        self.assertIsNone(self.proof())

    def test_unrelated_or_missing_evidence(self):
        self.session.context_info = {"sha256": "test"}
        self.assertIsNone(self.proof())
        self.session.context_info = None
        self.receipt.clear()
        self.assertIsNone(self.proof())

    def test_other_subject_keeps_formula_open(self):
        self.scenario["conditions"][1]["parameters"]["subject"] = "conn"
        self.assertIsNone(self.proof())

    def test_exact_operation_alternatives_and_existing_observation(self):
        names = ["Read", "Write"]
        binding = self.scenario["bindings"][-1]["selector"]
        binding["names"] = names
        self.scenario["logic"] = {"condition": "execution"}
        requested = {(MODULE, PACKAGE, n) for n in names}
        self.assertEqual(set(profile_operations({**self.profile, "scenarios": [self.scenario]},
                                                self.profile["components"][0])), requested)
        self.receipt = {"absent_operations": [[MODULE, PACKAGE, "Read"], ["other", PACKAGE, "Write"]]}
        self.assertIsNone(self.proof())
        self.receipt["absent_operations"].append([MODULE, PACKAGE, "Write"])
        self.assertEqual(self.proof()["cases"][0]["false_conditions"], ["execution"])
        self.assertIsNone(linked_method_disproof(self.profile, self.scenario, self.session,
                                                 [{"condition_id": "execution", "value": "TRUE"}]))
        self.scenario["conditions"][0]["parameters"]["state"] = "present"
        self.assertIsNone(self.proof())

    def test_ssh_channel_requires_its_own_connection(self):
        self.scenario["bindings"].append({"id": "channel", "selector": {
            "kind": "domain_object", "type": "ssh.channel", "context": "conn"}})
        self.scenario["logic"] = {"condition": "authority"}
        self.scenario["conditions"][1]["parameters"].update(subject="channel", property="ssh.channel.independent_handoff_service")
        self.receipt = {"absent_families": {"ssh_channel_mux": {"package": PACKAGE}}}
        self.assertEqual(self.proof()["cases"][0]["false_conditions"], ["authority"])
        self.scenario["bindings"][1]["selector"]["component"] = "other"
        self.assertIsNone(self.proof())
        self.scenario["bindings"][-1]["selector"]["context"] = "runtime"
        self.assertIsNone(self.proof())

    def _http_scenario(self, role="server", object_type="web.http.exchange"):
        net = "golang.org/x/net"
        self.profile["components"][0]["name"] = net
        properties = [("role", "web.http.endpoint_role", role), ("owner", "web.http.implementation_module", net),
                      ("proto", "web.http.version", "http2")]
        self.scenario = {
            "component_refs": ["lib"], "bindings": [{"id": "runtime", "selector": {"kind": "root_context", "name": "runtime"}}]
            + [{"id": s, "selector": {"kind": "domain_object", "type": object_type, "context": "runtime"}}
               for s in ("exchange", "other")],
            "conditions": [{"kind": "domain_property", "id": label, "support": {"basis": "derived"},
                            "parameters": {"subject": "exchange", "property": key, "operator": "eq", "expected": {"literal": value}}}
                           for label, key, value in properties],
            "logic": {"all": [{"condition": label} for label, _, _ in properties]}}
        return net

    def test_http_server_requires_mandatory_implementation_and_protocol_on_same_exchange(self):
        net = self._http_scenario()
        self.receipt = {"absent_families": {"http2_server": {"package": net + "/http2"}}}
        evidence = self.proof()["cases"][0]["evidence_by_condition"]["role"]
        self.assertEqual(evidence["under_required_conditions"], ["owner", "proto"])
        self.scenario["conditions"][0]["parameters"]["expected"]["literal"] = "client"
        self.assertIsNone(self.proof())
        self.receipt = {"absent_families": {"http2_client": {"package": net + "/http2"}}}
        evidence = self.proof()["cases"][0]["evidence_by_condition"]["role"]
        self.assertEqual(evidence["absent_family"], "http2_client")
        self.scenario["conditions"][1]["parameters"]["subject"] = "other"
        self.assertIsNone(self.proof())
        self.scenario["conditions"][1]["parameters"]["subject"] = "exchange"
        self.scenario["logic"] = {"all": [{"condition": "role"}, {"any": [{"condition": "owner"}, {"condition": "proto"}]}]}
        self.assertIsNone(self.proof())

    def _http2_init_only(self):
        package = self._http_scenario("client", "web.http.connection") + "/http2"
        self.scenario["bindings"].append({"id": "build", "selector": {"kind": "root_context", "name": "build"}})
        self.scenario["conditions"].append({
            "id": "member", "kind": "environment", "support": {"basis": "documented"},
            "parameters": {"subject": "build", "feature": "go.build.packages", "operator": "contains_any",
                           "expected": {"literal": [package]}, "at": "build"}})
        self.scenario["logic"]["all"].append({"condition": "member"})
        self.receipt = {"closed_packages": {package: "a" * 64},
                        "compiled_package_members": {package: ["a" * 64, "http2/transport.go"]}}
        return package

    def test_http2_init_only_disproves_execution_not_build_membership(self):
        package = self._http2_init_only()
        rows = [{"condition_id": "member", "value": "TRUE"}]
        case = linked_method_disproof(self.profile, self.scenario, self.session, rows)["cases"][0]
        self.assertEqual(case["false_conditions"], ["role"])
        self.assertEqual(case["evidence_by_condition"]["role"], {
            "package": package, "closed_package_sha256": "a" * 64,
            "build_condition": "member", "under_required_conditions": ["owner", "proto"]})
        rows.append({"condition_id": "role", "value": "TRUE"})
        self.assertIsNone(linked_method_disproof(self.profile, self.scenario, self.session, rows))
        self.session.context_info = {"sha256": "test"}
        self.assertIsNone(self.proof())
        self.session.context_info = None
        self.session.observation_errors = {"context": "snapshot mismatch"}
        self.assertIsNone(self.proof())

    def test_http2_init_only_requires_consistent_package_evidence(self):
        package = self._http2_init_only()
        for digest in (None, "absent", "a" * 63, "b" * 64):
            self.receipt["closed_packages"][package] = digest
            self.assertIsNone(self.proof())
        self.receipt["closed_packages"][package] = "a" * 64
        self.receipt["compiled_package_members"] = {package + "/hpack": ["a" * 64, "hpack.go"]}
        self.assertIsNone(self.proof())
        del self.receipt["compiled_package_members"]
        self.assertIsNone(self.proof())

    def test_http2_init_only_requires_same_connection_and_mandatory_guards(self):
        for i in range(4):
            self._http2_init_only()
            c = self.scenario["conditions"][i]
            with self.subTest(condition=c["id"]):
                c["support"]["basis"] = "hypothesis"
                self.assertIsNone(self.proof())
                c["support"]["basis"] = "derived"
                c["parameters"]["subject"] = "other"
                self.assertIsNone(self.proof())
        for i, value in [(1, "stdlib"), (2, "http1"), (3, ["golang.org/x/net/http2", "net/http"])]:
            self._http2_init_only()
            self.scenario["conditions"][i]["parameters"]["expected"]["literal"] = value
            self.assertIsNone(self.proof())
        self._http2_init_only()
        self.scenario["logic"] = {"all": [{"condition": "role"}, {"condition": "member"},
                                          {"any": [{"condition": "owner"}, {"condition": "proto"}]}]}
        self.assertIsNone(self.proof())
        self._http2_init_only()
        self.scenario["logic"] = {"any": [self.scenario["logic"], {"condition": "member"}]}
        self.assertIsNone(self.proof())

    def test_invalid_observation_prevents_static_disproof(self):
        self.session.observation_errors = {"context": "snapshot mismatch"}
        self.assertIsNone(self.proof())

    def test_key_parser_absence_requires_both_families_and_bound_provenance(self):
        self.scenario["bindings"].extend({"id": name, "selector": {
            "kind": "domain_object", "type": "ssh.public_key_verification", "context": "runtime"}} for name in ("key", "other"))
        self.scenario["conditions"] = [
            {"id": id, "kind": "domain_property", "support": {"basis": "derived"},
             "parameters": {"subject": "key", "property": prop, "operator": "eq", "expected": {"literal": val}}}
            for id, prop, val in [("origin", "ssh.key.parsed_from", "external_by_ssh_parser"),
                                  ("rsa", "ssh.key.algorithm_family", "rsa"), ("dsa", "ssh.key.algorithm_family", "dsa")]]
        self.scenario["logic"] = {"all": [{"condition": "origin"}, {"any": [{"condition": "rsa"}, {"condition": "dsa"}]}]}
        self.receipt = {"absent_families": {"ssh_rsa_parser": {"package": PACKAGE}}}
        self.assertIsNone(self.proof())
        self.receipt["absent_families"]["ssh_dsa_parser"] = {"package": PACKAGE}
        self.assertEqual(self.proof()["cases"][0]["false_conditions"], ["rsa", "dsa"])
        self.scenario["conditions"][0]["parameters"]["subject"] = "other"
        self.assertIsNone(self.proof())

    def test_wire_rejects_unrequested_or_malformed_absence(self):
        proof = {"elf_sha256": "a" * 64, "no_inline_elf_sha256": "b" * 64, "closed_packages": {}}
        session = SimpleNamespace(record={}, snapshot_id="test", executable_operations_supported=True,
                                  executable_operations={(MODULE, PACKAGE, "Read")},
                                  _exchange=lambda req: {**req, "status": "OK", "proof": proof})
        for bad in (None, [[MODULE, PACKAGE, "Other"]], ["Read"]):
            proof["absent_operations"] = bad
            with self.assertRaises(ProtocolError):
                GoSession.executable_scope(session)
        proof["absent_operations"] = [[MODULE, PACKAGE, "Read"]]
        self.assertEqual(GoSession.executable_scope(session), proof)
        self.assertEqual(session.record["executable_scope_request"]["operations"], [(MODULE, PACKAGE, "Read")])

    def test_wire_checks_inline_operation_and_physical_site(self):
        op = [MODULE, PACKAGE, "Read"]
        site = {"file": "read.go", "function": "example.org/client.Read", "line": 7, "column": 9,
                "detail": "Compiler inline site", "sha256": "c" * 64}
        proof = {"elf_sha256": "a" * 64, "no_inline_elf_sha256": "b" * 64, "closed_packages": {}}
        session = SimpleNamespace(record={}, snapshot_id="test", executable_operations_supported=True,
                                  executable_operations={tuple(op)}, _exchange=lambda req: {**req, "status": "OK", "proof": proof})
        for invalid in ({"operation": [MODULE, PACKAGE, "Other"], "site": site},
                        {"operation": op, "site": {**site, "sha256": ""}},
                        {"operation": op, "site": {**site, "line": 0}},
                        {"operation": op, "site": site, "caller_module": {"path": "example.org/user"}},
                        {"operation": op, "site": site, "caller_module": {"path": "example.org/user",
                         "version": "v1.0.0", "file": "../other/call.go"}},
                        {"operation": op, "site": site, "caller_module": {"path": "example.org/user",
                         "version": "v1.0.0", "file": "C:/other/call.go"}}):
            proof["inline_calls"] = [invalid]
            with self.assertRaises(ProtocolError):
                GoSession.executable_scope(session)
        proof["inline_calls"] = [{"operation": op, "site": site}]
        proof["absent_operations"] = [op]
        with self.assertRaises(ProtocolError):
            GoSession.executable_scope(session)
        proof["absent_operations"] = []
        self.assertEqual(GoSession.executable_scope(session), proof)
