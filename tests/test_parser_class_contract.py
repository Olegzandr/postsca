"""Independent byte-recipe and request/snapshot checks for parser-class/1."""
from base64 import b64encode
from copy import deepcopy
import json
from pathlib import Path
from types import SimpleNamespace
import unittest
from unittest.mock import Mock

from postsca.analysis_protocol import ProtocolError, validate_session_capabilities
from postsca.go_session import GoSession
from postsca.parser_class_protocol import parser_model, validate_parser_class, validate_parser_receipts
from postsca.property_bindings import property_descriptor
from postsca.wire_protocol import validate_request, validate_response

FIXTURE = Path(__file__).parent / "fixtures/parser-class-contract/exchange.json"


def exchange():
    pair = json.loads(FIXTURE.read_bytes())
    return pair["request"], pair["response"]


class ParserClassContractTests(unittest.TestCase):
    def test_shared_exchange_and_exact_registered_capability(self):
        request, response = exchange()
        validate_request(request)
        validate_response(response, request)
        cap = {"handler_id": "data_property.parser_class", **property_descriptor(request)}
        validate_session_capabilities([cap])
        for field, value in (("feature", "value.string"), ("operator", "eq"), ("interpretation", "actual")):
            with self.subTest(field=field), self.assertRaises(ProtocolError):
                validate_session_capabilities([{**cap, field: value}])

    def test_forged_model_recipe_context_and_source_refs_rejected(self):
        request, original = exchange()
        changes = [
            lambda p,r:p.update(model_id="unknown-parser/1"),
            lambda p,r:p.update(model_sha256="0"*64),
            lambda p,r:p["model_sources"][0].update(fragment="unknown"),
            lambda p,r:p["model_sources"][0].update(sha256="0"*64),
            lambda p,r:p["dependency"].update(version="v2.2.8"),
            lambda p,r:p["dependency"].update(module="example.org/other"),
            lambda p,r:p["dependency"]["files"][0].update(sha256="0"*64),
            lambda p,r:p["witness"].update(recipe_id="another-recipe"),
            lambda p,r:p["witness"].update(sha256="0"*64),
            lambda p,r:p["witness"].update(source_byte_length=1),
            lambda p,r:p.update(argument_index=1),
            lambda p,r:p.update(path_id="bad-path"),
            lambda p,r:p.update(scope="somewhere"),
            lambda p,r:p.update(target_evidence=88),
            lambda p,r:p.update(argument_evidence=0),
            lambda p,r:p.update(chain_evidence=[0,0]),
            lambda p,r:p["domain"].update(complete=False),
            lambda p,r:r.update(request_id="another-request"),
            lambda p,r:r.update(snapshot_id="another-snapshot"),
            lambda p,r:r.update(status="FALSE"),
            lambda p,r:r["basis"].update(code="typed_call_present"),
            lambda p,r:r["basis"]["http_path"].update(path_id="0"*64),
        ]
        for index, change in enumerate(changes):
            with self.subTest(case=index), self.assertRaises(ProtocolError):
                response=deepcopy(original);change(response["basis"]["parser_class"],response)
                validate_response(response,request)

    def test_wrong_selected_symbol_module_argument_and_interpretation(self):
        original,response=exchange()
        for field in ("module","symbol","argument","interpretation"):
            request=deepcopy(original)
            if field=="module":request["components"][0]["name"]="example.org/other"
            elif field=="symbol":request["bindings"][0]["selector"]["names"]=["Other"]
            elif field=="argument":request["bindings"][1]["selector"]["index"]=1
            else:request["condition"]["parameters"]["interpretation"]="actual"
            with self.subTest(field=field),self.assertRaises(ProtocolError):validate_response(response,request)

    def test_domain_exclusions_and_unknown_are_not_witness_search_failure(self):
        cases=[
            ({"kind":"http_body","complete":True,"suffix_base64":"","max_bytes":1},"FALSE"),
            ({"kind":"http_body","complete":True,"suffix_base64":"","max_bytes":1020152},"UNKNOWN"),
            ({"kind":"http_body","complete":True,"suffix_base64":"IQ=="},"UNKNOWN"),
            ({"kind":"unknown","complete":False},"UNKNOWN"),
        ]
        for value,status in ((b"hello", "FALSE"),(b"[]","UNKNOWN"),("é".encode(),"UNKNOWN"),("hello".encode("utf-16"),"UNKNOWN")):
            cases.append(({"kind":"singleton","complete":True,"value_base64":b64encode(value).decode()},status))
        for domain,status in cases:
            with self.subTest(domain=domain):
                req,res=exchange();p=res["basis"]["parser_class"]
                p.update(domain=domain);p.pop("witness");res["status"]=status
                res['basis']['code']='parser_class_unknown' if status=='UNKNOWN' else 'parser_class_known'
                validate_response(res,req)
                res["status"]="TRUE"
                with self.assertRaises(ProtocolError):validate_response(res,req)

    def test_noncanonical_base64_and_competing_proofs_are_rejected(self):
        for raw in ("Zh==","Zg==\n"):
            req,res=exchange();p=res["basis"]["parser_class"];p.pop("witness")
            p["domain"]={"kind":"singleton","complete":True,"value_base64":raw};res["status"]="FALSE"
            with self.subTest(raw=raw),self.assertRaises(ProtocolError):validate_response(res,req)
        req,res=exchange();res["basis"]["class_property"]={}
        with self.assertRaises(ProtocolError):validate_response(res,req)

    def test_response_dependency_is_bound_to_open_snapshot_receipt(self):
        req,res=exchange();p=res["basis"]["parser_class"]
        receipts={p["model_id"]:deepcopy(p["dependency"])}
        validate_parser_class(res,req,receipts)
        receipts[p["model_id"]]["version"]="v2.2.8"
        with self.assertRaisesRegex(ProtocolError,"snapshot receipt"):validate_parser_class(res,req,receipts)

    def test_hello_receipt_cannot_claim_affected_version_for_fixed_inventory(self):
        _,res=exchange();p=res['basis']['parser_class']
        receipts={p['model_id']:deepcopy(p['dependency'])}
        inventory={'modules':[{'Path':'gopkg.in/yaml.v2','Version':'v2.2.7'}]}
        validate_parser_receipts(receipts,inventory)
        inventory['modules'][0]['Version']='v2.2.8'
        with self.assertRaisesRegex(ProtocolError,'module inventory'):validate_parser_receipts(receipts,inventory)
        inventory['modules'][0]['Version']='v2.2.7'
        inventory['modules'][0]['Replace']={'Path':'example.org/replacement'}
        with self.assertRaisesRegex(ProtocolError,'module inventory'):validate_parser_receipts(receipts,inventory)

    def test_session_requires_negotiation_and_proof(self):
        req,res=exchange()
        for negotiated, missing in ((False,False),(True,True)):
            response=deepcopy(res)
            if missing:response["basis"].pop("parser_class")
            runner=SimpleNamespace(project=Path('.'),package='.',tags=[],_wire_request=lambda v:v)
            session=GoSession(runner,Mock(),None,{})
            session.process.poll.return_value=None;session.snapshot_id=req["snapshot_id"]
            session.parser_classes=negotiated;session._exchange=lambda v:response
            with self.subTest(negotiated=negotiated),self.assertRaises(ProtocolError):session.check_request(req)
            session.process.kill.assert_called_once()


if __name__=="__main__":unittest.main()
