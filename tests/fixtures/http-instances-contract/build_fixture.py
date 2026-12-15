"""Build shared protocol fixtures; synthetic receipts are not execution evidence."""
from copy import deepcopy
import json
from pathlib import Path

HERE = Path(__file__).resolve().parent


def build():
    original = json.loads((HERE.parent / "http-joint-contract/exchange.json").read_bytes())
    rows = original["response"]["basis"]["http_joint"]["cases"]
    request = deepcopy(rows[0]["request"])
    request.update(query="http_instances", request_id="enumerate-target")
    records = []
    for ordinal in range(2):
        seed = deepcopy(rows[0]["response"]["basis"]["http_case"]["seed"])
        seed["frames"][0]["values"].append({"name": "call-context", "value": str(ordinal)})
        records.append({"instance_ref": f"{request['snapshot_id']}/{request['request_id']}/instance/{ordinal}",
                        "ordinal": ordinal, "scope": "admitted_request", "call": deepcopy(seed["call"]),
                        "chain": deepcopy(seed["chain"]), "seed": seed})
    response = {k: request[k] for k in ("protocol_version", "request_id", "snapshot_id")}
    response.update(status="OK", basis={"code": "http_instances", "reason": "Finite fixture traversal of two distinct wrapper contexts", "evidence": [],
        "instances": {"model": "http-instances/1", "binding_id": "target", "scope": "bounded_main_and_admitted_http/1",
            "search_complete": True, "states_complete": True, "reasons": [],
            "inspected_scope": {"entry_point": "main", "package": request["project_ref"]["package"],
                                "model": "http-admitted-body/1", "limits": {"max_steps": 4096, "max_instances": 128}},
            "instances": records}})
    selected_request, selected_response = deepcopy(rows[1]["request"]), deepcopy(rows[1]["response"])
    selected_request.update(request_id="selected-control", instance_ref=records[1]["instance_ref"])
    selected_response["request_id"] = selected_request["request_id"]
    case = selected_response["basis"]["http_case"]
    case.update(request_id=selected_request["request_id"],
                case_ref=f"{request['snapshot_id']}/{selected_request['request_id']}/http/0", seed=deepcopy(records[1]["seed"]))
    selected_response["basis"]["instance"] = {"instance_ref": records[1]["instance_ref"],
        "enumeration_request_id": request["request_id"], "snapshot_id": request["snapshot_id"]}
    return {"enumeration": {"request": request, "response": response},
            "selection": {"request": selected_request, "response": selected_response}}


if __name__ == "__main__":
    (HERE / "exchange.json").write_text(json.dumps(build(), ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
