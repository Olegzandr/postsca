"""Use the two linked executables to disprove an operation in a typed formula."""
import re

from .engine import evaluate_logic
from .exclusion_coverage import logic_for_build
from .ssh_server import HANDLER, absence_handler


MODULE = "golang.org/x/crypto"
PACKAGE = MODULE + "/ssh"
CHECKER_METHODS = frozenset({"(*CertChecker).Authenticate", "(*CertChecker).CheckHostKey",
                            "(*CertChecker).CheckCert"})


def _operations(condition, selectors, component, states=("reachable", "executed")):
    p = condition["parameters"]
    op = selectors.get(p.get("subject"), {})
    if (condition["kind"] == "operation" and p.get("state") in states
            and op.get("kind") == "symbol" and op.get("component") == component["id"]
            and op.get("package") and op.get("names")):
        return {(component["name"], op["package"], name) for name in op["names"]}
    return set()


def profile_operations(profile, component):
    for scenario in profile["scenarios"]:
        if component["id"] in scenario["component_refs"]:
            selectors = {b["id"]: b["selector"] for b in scenario["bindings"]}
            for condition in scenario["conditions"]:
                if condition["support"]["basis"] != "hypothesis":
                    yield from _operations(condition, selectors, component, ("present", "reachable", "executed"))


def linked_present_sites(profile, scenario, condition, session):
    """Source locations with an actual inline instance in the same executable."""
    if not getattr(session, "executable_operations_supported", False):
        return []
    selectors = {b["id"]: b["selector"] for b in scenario["bindings"]}
    keys = {key for component in profile["components"] if component["id"] in scenario["component_refs"]
            for key in _operations(condition, selectors, component, ("present",))}
    if not keys.intersection(getattr(session, "executable_operations", ())):
        return []
    proof = session.executable_scope() or {}
    return [item["site"] for item in proof.get("inline_calls", []) if tuple(item["operation"]) in keys]


def _required_property(scenario, subject, field, literal):
    expected = {"subject": subject, "property": field, "operator": "eq", "expected": {"literal": literal}}
    return next((c["id"] for c in scenario["conditions"] if c["kind"] == "domain_property"
                 and c["support"]["basis"] != "hypothesis" and c["parameters"] == expected
                 and evaluate_logic(scenario["logic"], {c["id"]: "FALSE"}) == "FALSE"), None)


def _runtime_family(profile, scenario, condition, selectors, component):
    if condition["kind"] != "domain_property":
        return None
    p = condition["parameters"]
    subject = p["subject"]
    obj = selectors[subject]
    if obj.get("component", component["id"]) != component["id"]:
        return None
    root = {"kind": "root_context", "name": "runtime"}
    if component["name"] == MODULE:
        parent = selectors.get(obj.get("context"), {})
        if parent.get("component", component["id"]) != component["id"]:
            return None
        if (obj.get("type") == "ssh.public_key_verification" and parent == root
                and p["property"] == "ssh.key.algorithm_family" and p["operator"] == "eq"):
            algorithm = p["expected"].get("literal")
            provenance = _required_property(scenario, subject, "ssh.key.parsed_from", "external_by_ssh_parser")
            if algorithm in ("rsa", "dsa") and provenance:
                # At the audited revision direct and certificate SSH wire keys
                # both dispatch through parsePubKey before this verification.
                return "ssh_" + algorithm + "_parser", PACKAGE, [provenance]
        if absence_handler(profile, scenario, condition) == HANDLER:
            return "ssh_server_auth", PACKAGE, []
        # A channel I/O event and a reply both belong to the same channel.
        # The response queue, like the channel, is created by the SSH mux.
        chain = []
        while obj.get("kind") == "domain_object" and subject not in chain:
            if obj.get("component", component["id"]) != component["id"]:
                return None
            chain.append(subject)
            subject = obj["context"]
            obj = selectors[subject]
        types = tuple(selectors[key]["type"] for key in chain)
        if obj == root and types in {("ssh.channel", "ssh.connection"), ("ssh.global_response_queue", "ssh.connection"),
                                     ("ssh.channel_io", "ssh.channel", "ssh.connection"),
                                     ("ssh.channel_reply", "ssh.channel", "ssh.connection")}:
            return "ssh_channel_mux", PACKAGE, []
    if (component["name"] == "golang.org/x/net" and obj.get("type") in {"web.http.exchange", "web.http.connection"}
            and selectors.get(obj.get("context")) == root and p["property"] == "web.http.endpoint_role"
            and p["operator"] == "eq" and p["expected"].get("literal") in ("server", "client")):
        guards = []
        for field, literal in (("web.http.implementation_module", component["name"]), ("web.http.version", "http2")):
            guard = _required_property(scenario, subject, field, literal)
            if not guard:
                return None
            guards.append(guard)
        return "http2_" + p["expected"]["literal"], "golang.org/x/net/http2", guards
    return None


def _required_methods(condition, selectors, component):
    p = condition["parameters"]
    obj = selectors.get(p.get("subject"), {})
    if condition["kind"] == "operation" and p["state"] in {"executed", "reachable"}:
        if obj.get("kind") == "symbol" and obj.get("component") == component and obj.get("package") == PACKAGE:
            names = frozenset(obj["names"])
            if names and names <= CHECKER_METHODS:
                return names
    if (condition["kind"] == "domain_property" and obj.get("type") == "ssh.certchecker_invocation"
            and p["property"] == "ssh.certchecker.selected_authority_configured"
            and obj.get("component", component) == component):
        parent = selectors.get(obj["context"], {})
        if (parent.get("type") == "ssh.connection" and parent.get("component", component) == component
                and selectors.get(parent.get("context")) == {"kind": "root_context", "name": "runtime"}):
            # The observed object itself requires an invocation. Its authority
            # configuration, in either state, cannot be observed without one.
            return CHECKER_METHODS
    return None


def _initialization_only_http2(proof, scenario, selectors, package):
    # Go certifies an audited package with only initialization in both images.
    # This leaves build membership true. Bind the proof to that exact package,
    # not another implementation of HTTP/2 or a sibling package in x/net.
    digest = proof.get("closed_packages", {}).get(package)
    members = proof.get("compiled_package_members", {})
    if not isinstance(digest, str) or not re.fullmatch(r"[a-f0-9]{64}", digest) or not isinstance(members, dict):
        return None
    files = members.get(package)
    if not isinstance(files, list) or len(files) < 2 or files[0] != digest:
        return None
    for c in scenario["conditions"]:
        p = c["parameters"]
        if (c["kind"] == "environment" and c["support"]["basis"] != "hypothesis"
                and selectors.get(p.get("subject")) == {"kind": "root_context", "name": "build"}
                and p.get("feature") == "go.build.packages" and p.get("operator") == "contains_any"
                and p.get("expected") == {"literal": [package]}
                and evaluate_logic(scenario["logic"], {c["id"]: "FALSE"}) == "FALSE"):
            return {"package": package, "closed_package_sha256": digest, "build_condition": c["id"]}
    return None


def linked_method_disproof(profile, scenario, session, rows=(), *, coverage=(), pointer="/logic"):
    if (not getattr(session, "executable_scope_supported", False) or
            any(getattr(session, key, None) for key in ("trace_info", "context_info", "control_info", "observation_errors"))):
        return None
    owners = [c for c in profile["components"] if c["id"] in scenario["component_refs"]]
    if len(owners) != 1 or owners[0]["ecosystem"] != "Go":
        return None
    owner = owners[0]
    selectors = {b["id"]: b["selector"] for b in scenario["bindings"]}
    confirmed = {r["condition_id"] for r in rows if r["value"] == "TRUE"}
    conditions = [c for c in scenario["conditions"] if c["support"]["basis"] != "hypothesis" and c["id"] not in confirmed]
    required = {c["id"]: methods for c in conditions if owner["name"] == MODULE
                and (methods := _required_methods(c, selectors, owner["id"]))}
    operations = {c["id"]: names for c in conditions if (names := _operations(c, selectors, owner))}
    families = {c["id"]: family for c in conditions if (family := _runtime_family(profile, scenario, c, selectors, owner))}
    if not (required or operations or families):
        return None
    proof = session.executable_scope() or {}
    absent = set(proof.get("absent_symbols", {}).get(PACKAGE, []))
    missing = {tuple(item) for item in proof.get("absent_operations", [])}
    evidence = {}
    for key, methods in required.items():
        if methods <= absent:
            evidence[key] = {"package": PACKAGE, "absent_symbols": sorted(methods)}
    for key, names in operations.items():
        if names <= missing:
            evidence[key] = {"package": next(iter(names))[1], "absent_operations": sorted(names)}
    for key, (family, package, guards) in families.items():
        receipt = proof.get("absent_families", {}).get(family, {})
        if receipt.get("package") == package:
            evidence[key] = {"package": package, "absent_family": family}
        elif family in ("http2_client", "http2_server"):
            closed = _initialization_only_http2(proof, scenario, selectors, package)
            if not closed:
                continue
            evidence[key] = closed
        else:
            continue
        if guards:
            # A scoped negative is conditional on the specified facts
            # about the same object (HTTP implementation or SSH parser).
            evidence[key]["under_required_conditions"] = guards
    blocked = [c["id"] for c in conditions if c["id"] in evidence]
    if evaluate_logic(logic_for_build(scenario["logic"], pointer, coverage), dict.fromkeys(blocked, "FALSE")) != "FALSE":
        return None
    return {"code": "affected_implementation_not_executable", "module": owner["name"],
            "packages": sorted({e["package"] for e in evidence.values()}),
            "snapshot_id": session.snapshot_id,
            "cases": [{"scope": "Implementations in both images of the same selected Go build",
                       "false_conditions": blocked, "evidence_by_condition": evidence}],
            "proof_ref": f"/analysis/commands/{session.runner.commands.index(session.record)}/executable_scope/proof"}
