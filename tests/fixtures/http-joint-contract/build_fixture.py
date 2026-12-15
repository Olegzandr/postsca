"""Rebuild the shared protocol-only exchange; no Go/application execution."""
from base64 import b64encode
from copy import deepcopy
from hashlib import sha256
import json
from pathlib import Path

HERE = Path(__file__).resolve().parent


def build():
    original = json.loads((HERE.parent / "shape-contract/exchange.json").read_bytes())
    request, response = original["request"], original["response"]
    request["snapshot_id"] = response["snapshot_id"] = "http-joint-snapshot"
    response["basis"]["code"] = "class_property_known"
    shape = response["basis"]["class_property"]
    shape.update(scope="admitted_request", domain={"kind": "http_body", "complete": True}, constraints=[], witness_source="[]")
    http = {"model": "http-admitted-body/1", "path_id": shape["path_id"], "scope": "admitted_request",
            "target_evidence": 0, "argument_evidence": 1, "argument_index": 0, "chain_evidence": [0], "byte_relation": "identity"}
    response["basis"]["http_path"] = http
    point, arg = response["basis"]["evidence"]
    seed = {"model": "http-admitted-body/1", "scope": "admitted_request", "path_id": shape["path_id"],
            "operation": {"module": "example.org/http-argument", "package": "example.org/http-argument", "symbol": "Label"},
            "declaration": {"module": "example.org/http-argument", "package": "example.org/http-argument", "symbol": "Label"},
            "call": deepcopy(point), "chain": [deepcopy(point)],
            "frames": [{"function": "example.org/http-argument.main", "values": [{"name": "body", "value": '{"kind":"bytes","source":"request/1/body"}'}]}],
            "receiver_id": None, "route": {"mux_id": "mux/1", "handler": "handler/1", "pattern": "/", "request_id": "request/1",
              "source_id": "request/1/body", "serving": deepcopy(point)},
            "arguments": [{"kind": "text", "source_id": "request/1/body", "value_base64": "", "suffix_base64": "", "identity": True, "object_id": ""}],
            "argument_sites": [deepcopy(arg)], "domains": [{"source_id": "request/1/body", "min_bytes": 0, "max_bytes": None, "constraints": []}]}
    receipts = []
    for kind in ("reachable", "control", "json_class"):
        rq, rs = deepcopy(request), deepcopy(response)
        rq["request_id"] = rs["request_id"] = "joint-" + kind
        rq["condition"]["id"] = kind
        if kind != "json_class":
            rs["basis"].pop("class_property")
        if kind == "reachable":
            rq["condition"].update(kind="operation", parameters={"subject": "target", "state": "reachable"})
            rs["basis"]["code"] = "reachable_call_chain"
            for field in ("argument_evidence", "argument_index", "byte_relation"):
                rs["basis"]["http_path"].pop(field)
        elif kind == "control":
            rq["condition"].update(kind="data_control", parameters={"subject": "input", "actor": "actor", "extent": "choose", "at": "target"})
            rq["bindings"].append({"id": "actor", "kind": "principal", "description": "Admitted HTTP actor", "selector": {"kind": "role", "role": "actor.untrusted"}})
            rs["basis"]["code"] = "http_argument_identity"
        ref = rq["snapshot_id"] + "/" + rq["request_id"] + "/http/0"
        rs["basis"]["http_case"] = {"model": "http-admitted-joint/1", "case_ref": ref, "request_id": rq["request_id"], "snapshot_id": rq["snapshot_id"],
            "kind": kind, "argument_index": None if kind == "reachable" else 0, "seed": deepcopy(seed)}
        receipts.append({"case_ref": ref, "request_id": rq["request_id"], "request": rq, "response": rs})
    refs = [r["case_ref"] for r in receipts]
    joint_request = {"protocol_version": "2.0.0", "request_id": "joint-query", "snapshot_id": request["snapshot_id"], "project_ref": request["project_ref"],
         "query": "joint_feasibility", "cases": refs, "bindings": {"target": "shared_http_call", "input": "shared_http_argument"},
         "constraints": [{"kind": "same_path", "cases": refs}]}
    data = b"[]"
    common = {"kind": "json", "value_base64": b64encode(data).decode(), "byte_length": len(data), "sha256": sha256(data).hexdigest(),
              "source_byte_length": len(data), "source_sha256": sha256(data).hexdigest()}
    joint_response = {k: joint_request[k] for k in ("protocol_version", "request_id", "snapshot_id")}
    joint_response.update(status="TRUE", basis={"code": "http_joint_witness_valid", "reason": "One admitted byte witness satisfies the selected argument properties on the same typed HTTP execution variant.",
        "evidence": deepcopy(response["basis"]["evidence"]), "http_joint": {"model": "http-admitted-joint/1", "case_refs": refs, "cases": receipts,
            "bindings": deepcopy(joint_request["bindings"]), "constraints": deepcopy(joint_request["constraints"]), "seed": seed, "argument_index": 0,
            "outcome_code": "witness_valid", "common_witness": common}})
    return {"request": joint_request, "response": joint_response}


if __name__ == "__main__":
    (HERE / "exchange.json").write_text(json.dumps(build(), ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
