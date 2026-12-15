"""Shared HTTP joint protocol and immutable session-receipt regressions."""
from copy import deepcopy
import json
from pathlib import Path
from types import SimpleNamespace
import unittest
from unittest.mock import Mock

from postsca.analysis_protocol import ProtocolError
from postsca.go_session import GoSession
from postsca.http_joint_protocol import remember_http_case, validate_http_joint
from postsca.wire_protocol import validate_request, validate_response

FIXTURE = Path(__file__).parent / "fixtures/http-joint-contract/exchange.json"


def exchange():
    pair = json.loads(FIXTURE.read_bytes())
    return pair["request"], pair["response"]


def unknown_property(response):
    row = response["basis"]["http_joint"]["cases"][-1]
    row["request"]["condition"]["parameters"]["interpretation"] = "actual"
    row["response"]["status"] = "UNKNOWN"
    basis = row["response"]["basis"]
    basis["code"] = "class_property_unknown"
    proof = basis["class_property"]
    proof["interpretation"] = "actual"
    proof.pop("witness_value")
    proof.pop("witness_source")


def unknown_joint(response):
    response["status"] = "UNKNOWN"
    response["basis"]["code"] = "http_joint_indeterminate_case"
    proof = response["basis"]["http_joint"]
    proof.update(outcome_code="indeterminate_case", seed=None, argument_index=None, common_witness=None)


def append_property(request, response):
    proof = response["basis"]["http_joint"]
    row = deepcopy(proof["cases"][-1])
    row["request_id"] = row["request"]["request_id"] = row["response"]["request_id"] = "second-property"
    row["request"]["condition"]["id"] = "second_property"
    case = row["response"]["basis"]["http_case"]
    case["request_id"] = row["request_id"]
    row["case_ref"] = case["case_ref"] = request["snapshot_id"] + "/second-property/http/0"
    proof["cases"].append(row)
    request["cases"].append(row["case_ref"])
    request["constraints"][0]["cases"] = list(request["cases"])
    proof["case_refs"] = list(request["cases"])
    proof["constraints"] = deepcopy(request["constraints"])
    return row


class HTTPJointContractTests(unittest.TestCase):
    def test_requested_receiver_alias_does_not_change_canonical_declaration(self):
        request, response = exchange()
        proof = response["basis"]["http_joint"]
        for row in proof["cases"]:
            row["request"]["bindings"][0]["selector"]["names"] = ["(*Pad).Stamp"]
            seed = row["response"]["basis"]["http_case"]["seed"]
            seed["operation"]["symbol"] = seed["declaration"]["symbol"] = "(*Pad).Stamp"
            seed["receiver_id"] = "object/known"
        proof["seed"]["operation"]["symbol"] = proof["seed"]["declaration"]["symbol"] = "(*Pad).Stamp"
        proof["seed"]["receiver_id"] = "object/known"
        alias = proof["cases"][1]
        alias["request"]["bindings"][0]["selector"]["names"] = ["(*Alias).Stamp"]
        alias["response"]["basis"]["http_case"]["seed"]["operation"]["symbol"] = "(*Alias).Stamp"
        validate_response(response, request)
        alias["response"]["basis"]["http_case"]["seed"]["declaration"]["symbol"] = "(*Other).Stamp"
        with self.assertRaises(ProtocolError):
            validate_response(response, request)
        response["status"] = "FALSE"
        response["basis"]["code"] = "http_joint_incompatible_context"
        proof.update(outcome_code="incompatible_context", seed=None, argument_index=None, common_witness=None)
        validate_response(response, request)

    def test_different_origin_alone_does_not_prove_different_argument_values(self):
        request, response = exchange()
        proof = response["basis"]["http_joint"]
        seed = proof["cases"][-1]["response"]["basis"]["http_case"]["seed"]
        seed["arguments"][0]["source_id"] = "request/2/body"
        seed["domains"][0]["source_id"] = "request/2/body"
        response["status"] = "FALSE"
        response["basis"]["code"] = "http_joint_incompatible_source"
        proof.update(outcome_code="incompatible_source", seed=None, argument_index=None, common_witness=None)
        with self.assertRaises(ProtocolError):
            validate_response(response, request)
        response["status"] = "UNKNOWN"
        response["basis"]["code"] = "http_joint_context_not_established"
        proof["outcome_code"] = "context_not_established"
        validate_response(response, request)

    def test_unknown_method_receiver_cannot_support_positive_joint(self):
        request, response = exchange()
        proof = response["basis"]["http_joint"]
        for row in proof["cases"]:
            row["request"]["bindings"][0]["selector"]["names"] = ["(Pad).Stamp"]
            seed = row["response"]["basis"]["http_case"]["seed"]
            seed["operation"]["symbol"] = "(Pad).Stamp"
            seed["declaration"]["symbol"] = "(Pad).Stamp"
            seed["receiver_id"] = "unknown"
        proof["seed"]["operation"]["symbol"] = "(Pad).Stamp"
        proof["seed"]["declaration"]["symbol"] = "(Pad).Stamp"
        proof["seed"]["receiver_id"] = "unknown"
        with self.assertRaisesRegex(ProtocolError, "established method receiver"):
            validate_response(response, request)
        proof["cases"][-1]["response"]["basis"]["http_case"]["seed"]["receiver_id"] = "object/known"
        response["status"] = "FALSE"
        response["basis"]["code"] = "http_joint_incompatible_context"
        proof.update(outcome_code="incompatible_context", seed=None, argument_index=None, common_witness=None)
        with self.assertRaisesRegex(ProtocolError, "known receivers"):
            validate_response(response, request)

    def test_disjoint_source_lengths_need_not_mean_disjoint_argument_lengths(self):
        request, response = exchange()
        first = response["basis"]["http_joint"]["cases"][-1]
        second = append_property(request, response)
        first["response"]["basis"]["class_property"]["domain"].update(min_bytes=2, max_bytes=2)
        first["response"]["basis"]["http_case"]["seed"]["domains"][0].update(min_bytes=2, max_bytes=2)
        basis = second["response"]["basis"]
        basis["class_property"]["domain"].update(min_bytes=1, max_bytes=1, suffix="]")
        basis["class_property"]["witness_source"] = "["
        basis["http_case"]["seed"]["domains"][0].update(min_bytes=1, max_bytes=1)
        basis["http_case"]["seed"]["arguments"][0].update(suffix_base64="XQ==", identity=False)
        basis["http_path"]["byte_relation"] = "influence"
        for row in (first, second):
            validate_response(row["response"], row["request"])
        response["status"] = "FALSE"
        response["basis"]["code"] = "http_joint_incompatible_domain"
        response["basis"]["http_joint"].update(outcome_code="incompatible_domain", seed=None, argument_index=None, common_witness=None)
        with self.assertRaisesRegex(ProtocolError, "no proven contradiction"):
            validate_response(response, request)
        response["status"] = "UNKNOWN"
        response["basis"]["code"] = "http_joint_context_not_established"
        response["basis"]["http_joint"]["outcome_code"] = "context_not_established"
        validate_response(response, request)

    def test_feasible_members_use_one_common_value_not_equal_private_witnesses(self):
        request, response = exchange()
        row = append_property(request, response)
        row["response"]["basis"]["class_property"].update(witness_value='[""]', witness_source='[""]')
        validate_response(response, request)  # [] also satisfies the second predicate.

    def test_individually_valid_domains_can_have_a_proved_empty_intersection(self):
        request, response = exchange()
        first = response["basis"]["http_joint"]["cases"][-1]
        second = append_property(request, response)
        first["response"]["basis"]["class_property"]["domain"]["max_bytes"] = 2
        first["response"]["basis"]["http_case"]["seed"]["domains"][0]["max_bytes"] = 2
        second["response"]["basis"]["class_property"].update(witness_value='[""]', witness_source='[""]')
        second["response"]["basis"]["class_property"]["domain"]["min_bytes"] = 3
        second["response"]["basis"]["http_case"]["seed"]["domains"][0]["min_bytes"] = 3
        for row in (first, second):
            validate_response(row["response"], row["request"])
        with self.assertRaises(ProtocolError):
            validate_response(response, request)
        response["status"] = "FALSE"
        response["basis"]["code"] = "http_joint_incompatible_domain"
        response["basis"]["http_joint"].update(outcome_code="incompatible_domain", seed=None, argument_index=None, common_witness=None)
        validate_response(response, request)

    def test_shared_positive_exchange_and_original_receipts(self):
        request, response = exchange()
        validate_request(request)
        validate_response(response, request)
        cache = {}
        for row in response["basis"]["http_joint"]["cases"]:
            validate_request(row["request"])
            validate_response(row["response"], row["request"])
            remember_http_case(cache, row["request"], row["response"])
        validate_http_joint(response, request, cache)

    def test_tampered_snapshot_reference_binding_seed_and_witness_are_rejected(self):
        request, original = exchange()
        mutations = [
            lambda p,r:p["case_refs"].reverse(),
            lambda p,r:p["cases"].pop(),
            lambda p,r:p["cases"][0].update(case_ref="foreign/case"),
            lambda p,r:p["cases"][0]["request"].update(snapshot_id="foreign-snapshot"),
            lambda p,r:p["cases"][0]["response"].update(request_id="foreign-request"),
            lambda p,r:p["cases"][0]["response"]["basis"]["http_case"]["seed"].update(path_id="0"*64),
            lambda p,r:p["cases"][0]["response"]["basis"]["http_case"]["seed"]["operation"].update(symbol="Another"),
            lambda p,r:p["bindings"].update(input="another-argument"),
            lambda p,r:p["seed"]["frames"][0]["values"][0].update(value='"forged"'),
            lambda p,r:p.update(argument_index=1),
            lambda p,r:p["common_witness"].update(value_base64="e30="),
            lambda p,r:p["common_witness"].update(source_sha256="0"*64),
            lambda p,r:p["common_witness"].update(source_byte_length=3),
            lambda p,r:p.update(common_witness=None),
            lambda p,r:r.update(status="FALSE"),
            lambda p,r:r["basis"].update(code="unsupported"),
        ]
        for i, change in enumerate(mutations):
            with self.subTest(mutation=i), self.assertRaises(ProtocolError):
                response = deepcopy(original)
                change(response["basis"]["http_joint"], response)
                validate_response(response, request)

    def test_unknown_actual_property_is_never_promoted_to_feasible(self):
        request, response = exchange()
        unknown_property(response)
        with self.assertRaises(ProtocolError):
            validate_response(response, request)
        unknown_joint(response)
        validate_response(response, request)
        response["status"] = "FALSE"
        with self.assertRaises(ProtocolError):
            validate_response(response, request)

    def test_individual_false_does_not_establish_joint_incompatibility(self):
        request, response = exchange()
        row = response["basis"]["http_joint"]["cases"][-1]
        row["response"]["status"] = "FALSE"
        basis = row["response"]["basis"]
        basis["class_property"].update(domain={"kind":"singleton", "complete":True, "value":"plain"})
        basis["class_property"].pop("witness_value")
        basis["class_property"].pop("witness_source")
        basis["http_path"]["byte_relation"] = "independent"
        basis["http_case"]["seed"]["arguments"][0].update(source_id="", value_base64="cGxhaW4=", identity=False)
        unknown_joint(response)
        validate_response(response, request)
        response["status"] = "FALSE"
        with self.assertRaises(ProtocolError):
            validate_response(response, request)

    def test_matching_path_hash_does_not_merge_different_wrapper_contexts(self):
        request, response = exchange()
        case = response["basis"]["http_joint"]["cases"][-1]["response"]["basis"]["http_case"]
        case["seed"]["frames"][0]["values"][0]["value"] = '{"kind":"bytes","source":"different-call-context"}'
        with self.assertRaises(ProtocolError):
            validate_response(response, request)
        response["status"] = "UNKNOWN"
        response["basis"]["code"] = "http_joint_context_not_established"
        response["basis"]["http_joint"].update(outcome_code="context_not_established", seed=None, argument_index=None, common_witness=None)
        validate_response(response, request)

    def test_session_cache_is_immutable_and_receipt_forgery_fails(self):
        request, response = exchange()
        cache = {}
        for row in response["basis"]["http_joint"]["cases"]:
            remember_http_case(cache, row["request"], row["response"])
        row = response["basis"]["http_joint"]["cases"][0]
        original_reason = cache[row["case_ref"]]["response"]["basis"]["reason"]
        row["response"]["basis"]["reason"] = "Edited after the checked response"
        self.assertEqual(cache[row["case_ref"]]["response"]["basis"]["reason"], original_reason)
        validate_response(response, request)  # Still structurally consistent, but not the recorded response.
        with self.assertRaisesRegex(ProtocolError, "immutable session"):
            validate_http_joint(response, request, cache)

    def test_session_refuses_unregistered_cases_before_exchange(self):
        request, _ = exchange()
        runner = SimpleNamespace(project=Path('.'), package='.', tags=[], _wire_request=lambda v:v)
        session = GoSession(runner, Mock(), None, {})
        session.snapshot_id = request["snapshot_id"]
        session.http_joint = True
        session.process.poll.return_value = None
        session._exchange = Mock()
        with self.assertRaisesRegex(ProtocolError, "absent from this session"):
            session.check_request(request)
        session._exchange.assert_not_called()
        session.process.kill.assert_called_once()

    def test_extension_negotiation_and_missing_joint_proof(self):
        request, response = exchange()
        runner = SimpleNamespace(project=Path('.'), package='.', tags=[], _wire_request=lambda v:v)
        session = GoSession(runner, Mock(), None, {})
        session.snapshot_id = request["snapshot_id"]
        session.process.poll.return_value = None
        session._exchange = Mock(return_value=response)
        with self.assertRaisesRegex(ProtocolError, "negotiated"):
            session.check_request(request)
        session._exchange.assert_not_called()
        response["basis"].pop("http_joint")
        with self.assertRaisesRegex(ProtocolError, "correlated proof"):
            validate_response(response, request)


if __name__ == "__main__":
    unittest.main()
