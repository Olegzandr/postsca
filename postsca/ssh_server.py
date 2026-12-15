"""Refute SSH server and key-exchange predicates from one audited executable."""

from .wire_protocol import VERSION

MODULE = "golang.org/x/crypto"
PACKAGE = MODULE + "/ssh"
HANDLER = "go.ssh.server_role"
QUEUE_HANDLER = "go.ssh.key_exchange_queue"
ABSENCE_CODES = {HANDLER: "ssh_server_transport_absent", QUEUE_HANDLER: "ssh_key_exchange_queue_absent"}


def absence_handler(profile, scenario, condition):
    if condition["kind"] != "domain_property":
        return None
    owners = [c for c in profile["components"] if c["id"] in scenario["component_refs"]]
    if len(owners) != 1 or (owners[0]["ecosystem"], owners[0]["name"]) != ("Go", MODULE):
        return None
    p = condition["parameters"]
    if p["operator"] != "eq":
        return None
    bindings = {b["id"]: b["selector"] for b in scenario["bindings"]}
    obj = bindings[p["subject"]]
    if obj["kind"] != "domain_object":
        return None
    parent = bindings[obj["context"]]
    runtime = {"kind": "root_context", "name": "runtime"}
    if obj["type"] in ("ssh.auth_callback_return", "ssh.key_exchange_queue"):
        if not (parent.get("type") == "ssh.connection" and parent.get("kind") == "domain_object"
                and bindings.get(parent["context"]) == runtime):
            return None
        if obj["type"] == "ssh.auth_callback_return":
            return HANDLER
        if (p["property"] in ("ssh.queue.waiting_for_peer", "ssh.queue.receives_content")
                and p["expected"].get("literal") is True):
            return QUEUE_HANDLER
        return None
    if (obj["type"], p["property"]) not in {
        ("ssh.connection", "ssh.connection.role"), ("ssh.packet_decode", "ssh.decode.role")
    } or p["expected"] != {"literal": "server"}:
        return None
    if parent == runtime or (obj["type"] == "ssh.packet_decode" and parent["kind"] == "symbol"
            and parent["component"] == owners[0]["id"] and parent["package"] == PACKAGE):
        return HANDLER
    return None


def _constructor_check(session):
    request = {"protocol_version": VERSION, "query": "condition", "request_id": "ssh-server/constructor",
        "snapshot_id": session.snapshot_id, "project_ref": session.project_ref,
        "components": [{"id": "crypto", "ecosystem": "Go", "name": MODULE}],
        "bindings": [{"id": "constructor", "kind": "operation", "description": "SSH server entry",
            "selector": {"kind": "symbol", "component": "crypto", "package": PACKAGE, "names": ["NewServerConn"]}}],
        "condition": {"id": "constructor_executed", "kind": "operation",
            "parameters": {"subject": "constructor", "state": "executed"},
            "support": {"basis": "derived", "rationale": "Build probe for the audited SSH server entry.",
                        "evidence": [{"source": "ssh_server_source", "locator": "ssh/server.go:NewServerConn"}]}}}
    response = session.check_request(request)
    session.record["ssh_server_check"] = {"request": request, "response": response}
    basis = response["basis"]
    receipt = basis.get("call_coverage", {})
    if (response["status"] != "FALSE" or basis["code"] != "typed_call_absent"
            or receipt.get("symbol") != "NewServerConn" or receipt.get("package") != PACKAGE):
        return {}
    proofs = {}
    for ev in basis["evidence"]:
        if (ev["function"] == PACKAGE + ".NewServerConn" and
                ev["detail"].startswith("ssh_server_transport_absent/v1; package SHA-256 ")):
            handler = HANDLER
        elif (ev["function"] == PACKAGE + ".newHandshakeTransport" and
                ev["detail"].startswith("ssh_key_exchange_queue_absent/v1; ")):
            handler = QUEUE_HANDLER
        else:
            continue
        index = session.runner.commands.index(session.record)
        proofs[handler] = {"snapshot_id": session.snapshot_id, "project_ref": session.project_ref,
                           "module": MODULE, "package": PACKAGE, "evidence": ev,
                           "constructor_check_ref": f"/analysis/commands/{index}/ssh_server_check"}
    return proofs if HANDLER in proofs else {}


def observe_ssh_absence(profile, scenario, condition, result, session):
    handler = absence_handler(profile, scenario, condition)
    if not handler or not getattr(session, "call_coverage", False) or getattr(session, "trace_info", None):
        return
    if not hasattr(session, "ssh_absence_proofs"):
        session.ssh_absence_proofs = _constructor_check(session)
    proof = session.ssh_absence_proofs.get(handler)
    if proof:
        reason = ("Neither role can create the SSH key-exchange transport in this executable; "
                  "the required pending queue has no instance." if handler == QUEUE_HANDLER else
                  "The audited SSH server entry cannot execute in this build. "
                  "The required server-side observation has no instance.")
        result.update(status="FALSE", value="FALSE", completion="completed", selected_handler=handler,
            inspected_scope=proof, basis={"code": ABSENCE_CODES[handler], "reason": reason,
                "predicate": condition["parameters"], "evidence": [proof["evidence"]]})
    else:
        result.update(completion="completed", selected_handler=handler, basis={
            "code": "ssh_queue_absence_unproven" if handler == QUEUE_HANDLER else "ssh_server_absence_unproven",
            "predicate": condition["parameters"], "evidence": [],
            "reason": "The build has no complete absence proof for the required SSH path."})
