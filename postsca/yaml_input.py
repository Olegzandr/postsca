"""Project exact byte-input YAML predicates onto the admitted-body collector."""
from .wire_protocol import VERSION


def observe_yaml_input(profile, scenario, condition, row, session):
    p = condition["parameters"]
    if (condition["kind"] != "domain_property" or p.get("property") != "yaml.decode.input_origin"
            or p.get("operator") != "eq" or p.get("expected") != {"literal": "externally_chosen_unrestricted"}
            or not getattr(session, "http_joint", False)):
        return
    bindings = {b["id"]: b["selector"] for b in scenario["bindings"]}
    obj = bindings[p["subject"]]
    op = bindings.get(obj.get("context"), {})
    if (obj.get("type") != "yaml.decode" or op.get("kind") != "symbol"
            or op.get("package") != "gopkg.in/yaml.v2" or op.get("names") not in (["Unmarshal"], ["UnmarshalStrict"])
            or op.get("component") != obj.get("component")):
        return
    comp = next((c for c in profile["components"] if c["id"] == op["component"]), {})
    if (comp.get("ecosystem"), comp.get("name")) != ("Go", "gopkg.in/yaml.v2"):
        return
    operation = obj["context"]
    document = p["subject"]
    actor = "http_request_actor"
    while actor in (operation, document):
        actor += "_"
    req = {"protocol_version": VERSION, "query": "condition", "request_id": row["request_id"],
           "snapshot_id": session.snapshot_id, "project_ref": session.project_ref,
           "components": [{k: comp[k] for k in ("id", "ecosystem", "name")}],
           "bindings": [
               {"id": operation, "kind": "operation", "description": "Byte-input decoder", "selector": op},
               {"id": document, "kind": "value", "description": "Input document",
                "selector": {"kind": "argument", "of": operation, "index": 0}},
               {"id": actor, "kind": "principal", "description": "Untrusted input source",
                "selector": {"kind": "role", "role": "actor.untrusted"}}],
           "condition": {"id": "choice", "kind": "data_control", "support": condition["support"],
                         "parameters": {"subject": document, "actor": actor, "extent": "choose", "at": operation}}}
    response = session.check_request(req)
    basis = response["basis"]
    proof = basis.get("http_path") or {}
    proven = (response["status"] == "TRUE" and basis["code"] == "http_argument_identity"
              and proof.get("argument_index") == 0 and proof.get("byte_relation") == "identity")
    # A negative observation on one call cannot exclude other invocations.
    value = "TRUE" if proven else "UNKNOWN"
    row.update(status=value, value=value, completion="completed", selected_handler="yaml.byte_input_origin",
               operation_binding=obj["context"], inspected_scope={"snapshot_id": session.snapshot_id,
                   "input_check": {"request": req, "response": response}},
               basis={"code": "yaml_input_identity" if proven else "yaml_input_origin_unresolved",
                      "reason": basis["reason"], "evidence": basis.get("evidence", [])})
    # Preserve the original wire receipt so joint replay can correlate the
    # projected predicate with reachability on the very same invocation.
    if proven and basis.get("http_case"):
        row["basis"].update(http_case=basis["http_case"], http_path=proof)
