"""Independent schema and domain/witness correlation checks for shape/1."""
from copy import deepcopy
import json
from pathlib import Path
from types import SimpleNamespace
import unittest
from unittest.mock import Mock

from postsca.analysis_protocol import ProtocolError, validate_session_capabilities
from postsca.go_session import GoSession
from postsca.property_bindings import property_descriptor
from postsca.wire_protocol import validate_request, validate_response

ROOT = Path(__file__).resolve().parents[1]
FIXTURE = ROOT / "tests/fixtures/shape-contract/exchange.json"


def exchange():
    pair = json.loads(FIXTURE.read_bytes())
    return pair["request"], pair["response"]


def http_proof(response, domain, status, witness=None, source=None):
    result = deepcopy(response)
    result["status"] = status
    proof = result["basis"]["class_property"]
    proof.update(scope="admitted_request", domain=domain)
    proof.pop("witness_value", None)
    if witness is not None:
        proof["witness_value"] = witness
    if source is not None:
        proof["witness_source"] = source
    result["basis"]["http_path"] = {k: proof[k] for k in (
        "path_id", "scope", "target_evidence", "argument_evidence", "chain_evidence", "argument_index")}
    result["basis"]["http_path"].update(model="http-admitted-body/1", byte_relation="identity")
    return result


class ShapeContractTests(unittest.TestCase):
    def test_shared_exchange_and_exact_capabilities(self):
        request, response = exchange()
        validate_request(request)
        validate_response(response, request)
        cap = {**property_descriptor(request), "handler_id":"data_property.local_value"}
        validate_session_capabilities([cap])
        for field, value in [("feature","value.integer"),("operator","eq"),("operand","feature")]:
            with self.subTest(field=field), self.assertRaises(ProtocolError):
                validate_session_capabilities([{**cap, field:value}])
        actual = deepcopy(request)
        actual["condition"]["parameters"]["interpretation"] = "actual"
        self.assertEqual(property_descriptor(actual)["binding"]["subject"], "projected_argument")

    def test_bad_class_argument_interpretation_status_snapshot_and_evidence_are_rejected(self):
        request, original = exchange()
        changes = [
            lambda r:r["basis"]["class_property"].update(class_id="yaml.scanner_pathological_nesting"),
            lambda r:r["basis"]["class_property"].update(argument_index=1),
            lambda r:r["basis"]["class_property"].update(interpretation="actual"),
            lambda r:r.update(status="FALSE"),
            lambda r:r.update(snapshot_id="old-snapshot"),
            lambda r:r.update(request_id="another-request"),
            lambda r:r["basis"]["class_property"].update(target_evidence=55),
            lambda r:r["basis"]["class_property"].update(witness_value="{}"),
            lambda r:r["basis"]["class_property"]["domain"].update(complete=False),
            lambda r:r["basis"]["class_property"].update(path_id="not-a-sha256"),
            lambda r:r["basis"]["class_property"].update(scope="another-scope"),
            lambda r:r["basis"]["class_property"].update(argument_evidence=0),
            lambda r:r["basis"]["class_property"].update(chain_evidence=[0,0]),
            lambda r:r["basis"]["class_property"].update(reason="  "),
            lambda r:r["basis"]["class_property"].update(constraints=[" "]),
        ]
        for i, change in enumerate(changes):
            with self.subTest(case=i), self.assertRaises(ProtocolError):
                response=deepcopy(original);change(response);validate_response(response,request)

    def test_feasible_witness_preimage_bytes_and_complete_exclusions(self):
        request, response = exchange()
        for domain,status,witness,source in [
            ({"kind":"all_strings","complete":True},"TRUE","[]","[]"),
            ({"kind":"http_body","complete":True,"max_bytes":1},"FALSE",None,None),
            ({"kind":"http_body","complete":True,"max_bytes":8},"TRUE","[]","[]"),
            ({"kind":"http_body","complete":True,"suffix":"!"},"FALSE",None,None),
            ({"kind":"http_body","complete":True,"min_bytes":6,"max_bytes":6},"TRUE",'["ё"]','["ё"]'),
        ]:
            with self.subTest(domain=domain):
                validate_response(http_proof(response,domain,status,witness,source),request)
        bad=http_proof(response,{"kind":"http_body","complete":True,"max_bytes":5},"TRUE",'["ё"]','["ё"]')
        with self.assertRaises(ProtocolError):validate_response(bad,request)
        bad=http_proof(response,{"kind":"all_strings","complete":True},"FALSE")
        with self.assertRaises(ProtocolError):validate_response(bad,request)
        bad=http_proof(response,{"kind":"http_body","complete":True,"suffix":" "},"TRUE","[]","[]")
        with self.assertRaises(ProtocolError):validate_response(bad,request)
        bad=http_proof(response,{"kind":"all_strings","complete":True},"TRUE","[]","[]")
        bad["basis"]["http_path"]["path_id"]="b"*64
        with self.assertRaises(ProtocolError):validate_response(bad,request)

    def test_actual_does_not_promote_a_feasible_member_to_a_known_value(self):
        request,response=exchange()
        request["condition"]["parameters"]["interpretation"]="actual"
        response["basis"]["class_property"]["interpretation"]="actual"
        raw=http_proof(response,{"kind":"all_strings","complete":True},"UNKNOWN")
        validate_response(raw,request)
        with self.assertRaises(ProtocolError):validate_response({**raw,"status":"TRUE"},request)
        response["basis"]["class_property"].pop("witness_value")
        validate_response(response,request)

    def test_session_requires_negotiation_for_capabilities_and_proofs(self):
        request,response=exchange()
        cap={**property_descriptor(request),"handler_id":"data_property.local_value"}
        runner=SimpleNamespace(project=ROOT,package=".",tags=[],_wire_request=lambda r:r)
        process=Mock(); process.poll.return_value=None
        session=GoSession(runner,process,None,{})
        session._exchange=lambda m:{"protocol_version":"2.0.0","status":"OK","snapshot_id":"s",
                                    "project_loads":1,"capabilities":[cap]}
        with self.assertRaisesRegex(ProtocolError,"acknowledgement.*shape"):
            session._open()
        session.snapshot_id=request["snapshot_id"]
        session.class_shapes=False
        session._exchange=lambda m:response
        with self.assertRaisesRegex(ProtocolError,"negotiated shape"):
            session.check_request(request)
        process.kill.assert_called()


if __name__=="__main__":
    unittest.main()
