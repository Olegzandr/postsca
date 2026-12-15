"""Negotiated invocation enumeration, completeness scope and selection identity."""
from copy import deepcopy
import json
from pathlib import Path
from types import SimpleNamespace
import unittest
from unittest.mock import Mock

from postsca.analysis_protocol import ProtocolError
from postsca.go_session import GoSession
from postsca.http_instances_protocol import (enumeration_request, remember_enumeration,
    require_instance, validate_instance_response)
from postsca.wire_protocol import validate_request, validate_response

FIXTURE = Path(__file__).parent / "fixtures/http-instances-contract/exchange.json"


def fixture():
    return json.loads(FIXTURE.read_bytes())


class HTTPInstancesContractTests(unittest.TestCase):
    def test_shared_enumeration_and_selected_instance(self):
        pairs = fixture()
        cache = {}
        for pair in pairs.values():
            validate_request(pair["request"])
            validate_response(pair["response"], pair["request"])
        enumeration = pairs["enumeration"]
        remember_enumeration(cache, **enumeration)
        selected = pairs["selection"]
        validate_instance_response(selected["response"], selected["request"], cache)
        self.assertEqual(len(cache), 2)
        records = enumeration["response"]["basis"]["instances"]["instances"]
        self.assertEqual(records[0]["call"], records[1]["call"])
        self.assertNotEqual(records[0]["seed"]["frames"], records[1]["seed"]["frames"])

    def test_search_and_state_completeness_need_explicit_scope_and_stop_reasons(self):
        pair = fixture()["enumeration"]
        proof = pair["response"]["basis"]["instances"]
        proof.update(search_complete=False, states_complete=False)
        with self.assertRaisesRegex(ProtocolError, "incomplete traversal"):
            validate_response(pair["response"], pair["request"])
        proof["reasons"] = [{"code": "unknown_call", "reason": "An unresolved indirect call can hide later variants", "evidence": []}]
        validate_response(pair["response"], pair["request"])
        proof.update(search_complete=True, states_complete=True)
        with self.assertRaisesRegex(ProtocolError, "complete traversal"):
            validate_response(pair["response"], pair["request"])
        proof.update(search_complete=True, states_complete=False)
        validate_response(pair["response"], pair["request"])

    def test_empty_complete_and_partial_searches_are_different_receipts(self):
        pair = fixture()["enumeration"]
        proof = pair["response"]["basis"]["instances"]
        proof["instances"] = []
        validate_response(pair["response"], pair["request"])
        proof.update(search_complete=False, states_complete=False, reasons=[{
            "code": "step_limit", "reason": "Traversal budget was exhausted before all candidates were visited", "evidence": []}])
        validate_response(pair["response"], pair["request"])

    def test_foreign_ids_ordinals_seed_scope_and_limits_are_rejected(self):
        mutations = [
            lambda r: r.update(request_id="another-request"),
            lambda r: r.update(snapshot_id="another-snapshot"),
            lambda r: r["basis"]["instances"].update(binding_id="other"),
            lambda r: r["basis"]["instances"]["inspected_scope"].update(package="./other"),
            lambda r: r["basis"]["instances"]["inspected_scope"]["limits"].update(max_steps=10),
            lambda r: r["basis"]["instances"]["instances"][1].update(instance_ref="foreign-instance"),
            lambda r: r["basis"]["instances"]["instances"][1].update(ordinal=0),
            lambda r: r["basis"]["instances"]["instances"][0].update(seed=None),
            lambda r: r["basis"]["instances"]["instances"][0]["seed"]["operation"].update(symbol="Another"),
            lambda r: r["basis"]["instances"]["instances"][0]["chain"][-1].update(line=999),
        ]
        for index, change in enumerate(mutations):
            with self.subTest(index=index), self.assertRaises(ProtocolError):
                pair = fixture()["enumeration"]
                change(pair["response"])
                validate_response(pair["response"], pair["request"])

    def test_selection_keeps_immutable_seed_and_enumeration_identity(self):
        pairs, cache = fixture(), {}
        remember_enumeration(cache, **pairs["enumeration"])
        pair = pairs["selection"]
        for field, value in (("instance_ref", "foreign"), ("snapshot_id", "other"), ("enumeration_request_id", "other")):
            with self.subTest(field=field), self.assertRaises(ProtocolError):
                response = deepcopy(pair["response"])
                response["basis"]["instance"][field] = value
                validate_instance_response(response, pair["request"], cache)
        response = deepcopy(pair["response"])
        response["basis"]["http_case"]["seed"]["frames"][0]["values"][0]["value"] = '"forged"'
        with self.assertRaisesRegex(ProtocolError, "immutable enumerated seed"):
            validate_instance_response(response, pair["request"], cache)
        pairs["enumeration"]["response"]["basis"]["instances"]["instances"][1]["seed"]["frames"] = []
        validate_instance_response(pair["response"], pair["request"], cache)

    def test_foreign_selection_or_changed_symbol_is_rejected_before_go(self):
        for mutation in (lambda q: q.update(instance_ref="foreign"),
                         lambda q: q["bindings"][0]["selector"].update(names=["Another"])):
            with self.subTest(mutation=mutation):
                pairs = fixture()
                session = self.session()
                remember_enumeration(session.instances, **pairs["enumeration"])
                request = pairs["selection"]["request"]
                mutation(request)
                with self.assertRaises(ProtocolError):
                    session.check_request(request)
                session._exchange.assert_not_called()

    def test_session_negotiates_and_caches_before_selection(self):
        pairs = fixture()
        session = self.session()
        session._exchange.side_effect = [pairs["enumeration"]["response"], pairs["selection"]["response"]]
        response = session.enumerate_instances(pairs["enumeration"]["request"])
        self.assertEqual(response, pairs["enumeration"]["response"])
        self.assertEqual(session.check_request(pairs["selection"]["request"]), pairs["selection"]["response"])
        self.assertEqual(len(session.instances), 2)
        self.assertEqual(len(session.http_cases), 1)

    def test_non_negotiated_session_and_unselected_receipt_are_rejected(self):
        pair = fixture()["enumeration"]
        session = self.session()
        session.http_instances = False
        with self.assertRaisesRegex(ProtocolError, "negotiated"):
            session.enumerate_instances(pair["request"])
        session._exchange.assert_not_called()
        pair = fixture()["selection"]
        pair["request"].pop("instance_ref")
        with self.assertRaisesRegex(ProtocolError, "unselected"):
            validate_response(pair["response"], pair["request"])

    def test_limits_and_wrong_enumeration_form_are_rejected(self):
        original = fixture()["enumeration"]["request"]
        for limits in ({"max_steps": True, "max_instances": 5}, {"max_steps": 0, "max_instances": 5},
                       {"max_steps": 4097, "max_instances": 5}, {"max_steps": 5, "max_instances": 129}, {"unknown": 5}):
            with self.subTest(limits=limits), self.assertRaises(ProtocolError):
                enumeration_request(original, limits=limits)
        request = enumeration_request(original, limits={"max_steps": 5})
        response = fixture()["enumeration"]["response"]
        response["basis"]["instances"]["inspected_scope"]["limits"]["max_steps"] = 5
        validate_response(response, request)
        request = deepcopy(original)
        request["condition"]["parameters"]["state"] = "executed"
        with self.assertRaisesRegex(ProtocolError, "reachable"):
            validate_request(request)

    def test_selected_unknown_retains_receipt_without_creating_http_case(self):
        pair = fixture()["selection"]
        pair["response"].update(status="UNKNOWN")
        pair["response"]["basis"] = {"code": "unsupported", "reason": "Predicate not supported for these values", "evidence": [],
                                     "instance": pair["response"]["basis"]["instance"]}
        validate_response(pair["response"], pair["request"])

    def test_local_selection_keeps_its_physical_call_without_claiming_http_seed(self):
        pairs = fixture()
        enumeration = pairs["enumeration"]
        record = enumeration["response"]["basis"]["instances"]["instances"][1]
        record.update(scope="local_main", seed=None)
        validate_response(enumeration["response"], enumeration["request"])
        cache = {}
        remember_enumeration(cache, **enumeration)
        request = deepcopy(enumeration["request"])
        request.update(query="condition", request_id="local-reachable", instance_ref=record["instance_ref"])
        response = {k: request[k] for k in ("protocol_version", "request_id", "snapshot_id")}
        response.update(status="TRUE", basis={"code": "reachable_call_chain", "reason": "The selected direct call is reached",
            "evidence": deepcopy(record["chain"]), "instance": {"instance_ref": record["instance_ref"],
                "enumeration_request_id": enumeration["request"]["request_id"], "snapshot_id": request["snapshot_id"]}})
        validate_response(response, request)
        validate_instance_response(response, request, cache)
        response["basis"]["evidence"][-1]["line"] += 1
        with self.assertRaisesRegex(ProtocolError, "call anchor"):
            validate_instance_response(response, request, cache)

    def session(self):
        pairs = fixture()
        runner = SimpleNamespace(project=Path('.'), package='.', tags=[], _wire_request=lambda v:v)
        session = GoSession(runner, Mock(), None, {})
        session.snapshot_id = pairs["enumeration"]["request"]["snapshot_id"]
        session.http_instances = session.http_joint = True
        session.process.poll.return_value = None
        session._exchange = Mock()
        return session


if __name__ == "__main__":
    unittest.main()
