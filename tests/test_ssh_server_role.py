import unittest
from types import SimpleNamespace
from unittest.mock import Mock

from postsca.engine import evaluate_scenario
from postsca.ssh_server import HANDLER, MODULE, QUEUE_HANDLER, absence_handler, observe_ssh_absence


class ServerRoleTests(unittest.TestCase):
    def setUp(self):
        self.profile = {"components": [{"id": "lib", "name": MODULE, "ecosystem": "Go"}]}
        self.condition = {"id": "server", "kind": "domain_property", "parameters": {
            "subject": "conn", "property": "ssh.connection.role", "operator": "eq",
            "expected": {"literal": "server"}}}
        self.scenario = {"id": "example", "component_refs": ["lib"], "bindings": [
            {"id": "conn", "selector": {"kind": "domain_object", "type": "ssh.connection", "context": "rt"}},
            {"id": "rt", "selector": {"kind": "root_context", "name": "runtime"}}],
            "conditions": [self.condition], "logic": {"condition": "server"}}

    def test_only_exact_owner_role_and_context(self):
        self.assertTrue(absence_handler(self.profile, self.scenario, self.condition))
        self.condition["parameters"]["expected"]["literal"] = "client"
        self.assertFalse(absence_handler(self.profile, self.scenario, self.condition))
        self.condition["parameters"]["expected"]["literal"] = "server"
        self.scenario["bindings"][1]["selector"]["name"] = "build"
        self.assertFalse(absence_handler(self.profile, self.scenario, self.condition))
        self.scenario["bindings"][1]["selector"]["name"] = "runtime"
        self.profile["components"][0]["name"] = MODULE + "/fork"
        self.assertFalse(absence_handler(self.profile, self.scenario, self.condition))

    def test_server_callback_requires_parent_connection(self):
        self.scenario["bindings"].append({"id": "result", "selector": {
            "kind": "domain_object", "type": "ssh.auth_callback_return", "context": "conn"}})
        self.condition["parameters"].update(subject="result", property="ssh.auth_callback.permissions_present",
                                             expected={"literal": False})
        self.assertTrue(absence_handler(self.profile, self.scenario, self.condition))
        self.scenario["bindings"][2]["selector"]["context"] = "rt"
        self.assertFalse(absence_handler(self.profile, self.scenario, self.condition))

    def test_possible_call_or_missing_audit_receipt_stays_unknown(self):
        for status in ("UNKNOWN", "TRUE", "FALSE"):
            with self.subTest(status=status):
                response = {"status": status, "basis": {"code": "typed_call_absent", "evidence": [],
                    "call_coverage": {"symbol": "NewServerConn", "package": MODULE + "/ssh"}}}
                session = SimpleNamespace(call_coverage=True, record={}, project_ref={}, snapshot_id="s",
                                          check_request=Mock(return_value=response))
                for _ in range(2):
                    row = {"value": "UNKNOWN"}
                    observe_ssh_absence(self.profile, self.scenario, self.condition, row, session)
                    self.assertEqual((row["value"], row["basis"]["code"]), ("UNKNOWN", "ssh_server_absence_unproven"))
                session.check_request.assert_called_once()

    def test_queue_requires_its_own_receipt_for_the_same_connection(self):
        self.scenario["bindings"].append({"id": "q", "selector": {
            "kind": "domain_object", "type": "ssh.key_exchange_queue", "context": "conn"}})
        params = self.condition["parameters"]
        params.update(subject="q", property="ssh.queue.waiting_for_peer", expected={"literal": True})
        self.assertEqual(absence_handler(self.profile, self.scenario, self.condition), QUEUE_HANDLER)
        session = SimpleNamespace(call_coverage=True, ssh_absence_proofs={HANDLER: {"evidence": {}}})
        row = {"value": "UNKNOWN"}
        observe_ssh_absence(self.profile, self.scenario, self.condition, row, session)
        self.assertEqual((row["value"], row["basis"]["code"]), ("UNKNOWN", "ssh_queue_absence_unproven"))
        session.ssh_absence_proofs[QUEUE_HANDLER] = {"evidence": {}}
        observe_ssh_absence(self.profile, self.scenario, self.condition, row, session)
        self.assertEqual((row["value"], row["basis"]["code"]), ("FALSE", "ssh_key_exchange_queue_absent"))
        params["expected"] = {"literal": False}
        self.assertIsNone(absence_handler(self.profile, self.scenario, self.condition))
        params["expected"] = {"literal": True}
        self.scenario["bindings"][-1]["selector"]["context"] = "rt"
        self.assertIsNone(absence_handler(self.profile, self.scenario, self.condition))

    def test_other_branch_stays_open_and_negative_proof_cannot_supply_witness(self):
        facts = {"server": {"handler": HANDLER, "value": "FALSE", "proof_ref": "/proof"}}
        def verdict(logic):
            return evaluate_scenario({**self.scenario, "logic": logic}, [], applicability="TRUE",
                                     invariant_facts=facts)["verdict"]
        self.assertEqual(verdict({"condition": "server"}), "EXCLUDED")
        self.assertEqual(verdict({"any": [{"condition": "server"}, {"condition": "other"}]}), "UNKNOWN")
        self.assertEqual(verdict({"not": {"condition": "server"}}), "UNKNOWN")
