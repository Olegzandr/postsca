"""Index validated condition observations by the scope in which they were obtained.

The ledger uses JSON Pointers into the same analysis report. A physical site
identifies source in the typed snapshot. Runtime identities retain their
originating run and recording. The index never joins records on matching names.
"""
from copy import deepcopy
from .wire_protocol import VERSION, wire_condition
from .ssh_server import ABSENCE_CODES
from .domain_static import DOMAIN_ABSENCE_HANDLER
from .module_scope import HANDLER as MODULE_ABSENCE_HANDLER
from .repository_settings import CONFLICT, HANDLER as REPOSITORY_SETTING_HANDLER, UNRESOLVED


CALL_RESULTS = {"typed_call_present", "typed_argument_match"}
FIRST_SITE = {"local_string_flow", "local_string_no_flow", "local_string_changed",
              "property_value_known", "configuration_state_known", "http_argument_identity",
              "http_argument_independent", "http_argument_influence", "yaml_input_identity"}


def condition_row(condition, index, pointer, request_id, snapshot_id, instance=None):
    row = {"condition_id": condition["id"], "profile_pointer": f"{pointer}/conditions/{index}",
           "request_id": request_id, "protocol_version": VERSION, "snapshot_id": snapshot_id,
           "selected_handler": None, "status": "UNKNOWN", "value": "UNKNOWN", "completion": "not_started",
           "basis": {"code": "check_not_started", "reason": "Execution stopped before this condition", "evidence": []}}
    if instance is not None:
        row["instance_ref"] = instance["instance_ref"]
    if condition["kind"] == "source_stated":
        row.update(completion="not_dispatched", basis={
            "code": "source_stated_unverified",
            "reason": "Для этого условия из источника нет автоматической проверки на выбранной сборке.",
            "statement": condition["parameters"]["statement"],
            "source_refs": deepcopy(condition["support"]["evidence"]), "evidence": []})
    elif condition["kind"] == "manual_observation":
        row.update(completion="not_dispatched", basis={
            "code": "manual_observation_missing",
            "reason": "Для указанного объекта требуется ручное наблюдение в выбранном проекте.",
            "observation": deepcopy(condition["parameters"]), "question": condition["manual_question"],
            "source_refs": deepcopy(condition["support"]["evidence"]), "evidence": []})
    elif condition["kind"] == "domain_property":
        predicate = condition["parameters"]
        row.update(completion="not_dispatched", basis={
            "code": "predicate_handler_unavailable",
            "reason": f"Нет обработчика свойства {predicate['property']} объекта {predicate['subject']}.",
            "predicate": deepcopy(predicate), "source_refs": deepcopy(condition["support"]["evidence"]),
            "evidence": []})
    return row


def _source_site(row, index):
    point = row["basis"]["evidence"][index]
    binding = row.get("operation_binding")
    if binding and all(point.get(k) for k in ("file", "sha256", "line", "column")):
        return {"binding": binding, **{k: point[k] for k in ("file", "sha256", "line", "column")}}
    return None


def _identity_error(row, condition, snapshot_id):
    if row["snapshot_id"] != snapshot_id:
        return "The response belongs to a different open snapshot"
    if row.get("inspected_scope", {}).get("snapshot_id", snapshot_id) != snapshot_id:
        return "The inspected scope belongs to a different open snapshot"
    request = row.get("request")
    if not request:
        if any(k in row["basis"] for k in ("decision", "sequence", "protection", "call_coverage")):
            return "The observation has no corresponding request"
        return None  # The short operation result was correlated in the Go session.
    if (request["snapshot_id"] != snapshot_id or request["request_id"] != row["request_id"]
            or request["condition"] != wire_condition(condition)):
        return "The request, profile condition and returned response do not refer to the same check"
    external = request.get("external_refs", [])
    if any(r["snapshot_id"] != snapshot_id for r in external):
        return "An external reference belongs to a different open snapshot"
    receipts = {(r["kind"], r["sha256"]) for r in external}
    for field, digest, kind in (("trace_scope", "trace_sha256", "trace"),
                                ("experiment_scope", "document_sha256", "context"),
                                ("context_scope", "sha256", "context")):
        if field in row and (kind, row[field][digest]) not in receipts:
            return "The reported observation source differs from the request"
    order = row["basis"].get("sequence")
    if order:
        trace = row.get("trace_scope", {})
        if (order["run_id"] != trace.get("run_id") or order["trace_sha256"] != trace.get("trace_sha256")
                or trace.get("raw_sha256", order["raw_sha256"]) != order["raw_sha256"]):
            return "The event pairs refer to a different run or recording"
    for ref in row["basis"].get("observations", []):
        if ("context", ref["sha256"]) not in receipts:
            return "The cited record belongs to a different context document"
    if "decision" in row["basis"] or "protection" in row["basis"]:
        if not row.get("context_scope") or not row["basis"].get("observations"):
            return "The runtime result lacks an attached target context and supporting records"
    return None


def _row_scopes(row, condition):
    """Yield (scope, relative proof pointer, truth within this scope)."""
    basis = row["basis"]
    code = basis["code"]
    value = row["value"]
    if (row.get("selected_handler") == MODULE_ABSENCE_HANDLER and code == "component_implementation_absent"
            and value == "FALSE"):
        yield {"kind": "build_component_absence"}, "/inspected_scope", value
        return
    if row.get("selected_handler") == REPOSITORY_SETTING_HANDLER or code in (UNRESOLVED, CONFLICT):
        scope = {"kind": "build_configuration"}
        if "setting" in basis:
            scope["setting"] = deepcopy(basis["setting"])
        yield scope, "/basis", value
        return
    if row.get("selected_handler") == DOMAIN_ABSENCE_HANDLER and value == "FALSE":
        yield {"kind": "build_configuration"}, "/inspected_scope", value
        return
    if "object_observations" in basis and basis["object_observations"]:
        for i, observation in enumerate(basis["object_observations"]):
            scope = {"kind": "domain_object_instance",
                     **{key: observation[key] for key in ("frame", "binding", "object_id", "proof")}}
            if "reason" in observation:
                scope["reason"] = observation["reason"]
            yield scope, f"/basis/object_observations/{i}", observation["value"]
        return
    if code == ABSENCE_CODES.get(row.get("selected_handler")) and code and value == "FALSE":
        yield {"kind": "build_configuration"}, "/inspected_scope", value
        return
    if row.get("selected_handler") == "go.build.packages":
        yield {"kind": "build_package_graph"}, "/inspected_scope", value
        return
    if row.get("selected_handler") == "http_instances" and code == "complete_empty_call_search":
        yield {"kind": "all_applicable_calls", "operation_binding": row["operation_binding"],
               "site_count": 0, "enumeration_ref": basis["enumeration_ref"]}, "/basis", value
        return
    if "call_coverage" in basis:
        proof = basis["call_coverage"]
        yield {"kind": "all_applicable_calls", "operation_binding": row["operation_binding"],
               "site_count": len(proof["receiver_sites"])}, "/basis/call_coverage", value
        if "receiver_inventory" not in basis:
            return
    if any(name in basis for name in ("class_property", "parser_class")):
        field = next(name for name in ("class_property", "parser_class") if name in basis)
        proof = basis[field]
        scope = {"kind": "argument_class", field: deepcopy(proof),
                 "argument_site": deepcopy(basis["evidence"][proof["argument_evidence"]])}
        if site := _source_site(row, proof["target_evidence"]):
            scope["site"] = site
        if "http_path" in basis:
            scope["http_path"] = deepcopy(basis["http_path"])
        yield scope, f"/basis/{field}", value
        return
    if code == "receiver_inventory_known" and "receiver_inventory" in basis:
        inventory = basis["receiver_inventory"]
        origin = basis["evidence"][inventory["origin_evidence"]]
        mutations = [basis["evidence"][i] for i in inventory["mutation_evidence"]]
        scope = {"kind": "receiver_state_if_reached", "model": inventory["model"], "module": inventory["module"],
                 "version": inventory["version"], "symbol": inventory["symbol"], "elements": list(inventory["elements"]),
                 "receiver_variable": inventory["receiver_binding"], "origin_site": deepcopy(origin),
                 "mutation_sites": deepcopy(mutations)}
        if site := _source_site(row, inventory["call_evidence"]):
            scope["site"] = site
        if "call_coverage" not in basis:
            scope["coverage_gap"] = ("No proof covers every applicable call and receiver state. "
                                     + basis["reason"])
        yield scope, "/basis/receiver_inventory", value
        return
    if "sequence" in basis:
        order = basis["sequence"]
        family = {"run_id": order["run_id"], "trace_sha256": order["trace_sha256"],
                  "raw_sha256": order["raw_sha256"]}
        yield {"kind": "observed_pairs", **family}, "/basis/sequence", value
        for i, pair in enumerate(order["pairs"]):
            yield ({"kind": "event_pair", **family, "pair": deepcopy(pair)},
                   f"/basis/sequence/pairs/{i}", pair["status"])
        return
    if "protection" in basis:
        suite = basis["protection"]
        family = {"scope_id": suite["scope_id"], "run_id": suite["run_id"]}
        yield {"kind": "finite_suite", **family, "domain": list(suite["domain"])}, "/basis/protection", value
        blocked = set(suite["blocked_instances"])
        reached = set(suite["reached_instances"])
        for i, trial in enumerate(suite["cases"]):
            instance = trial["instance_id"]
            outcome = "UNKNOWN"
            if instance in reached and instance not in blocked:
                outcome = "FALSE"
            elif instance in blocked and instance not in reached:
                outcome = "TRUE"
            yield ({"kind": "trial", **family, "trial": deepcopy(trial)},
                   f"/basis/protection/cases/{i}", outcome)
        return
    if "decision" in basis:
        decision = basis["decision"]
        scope = {"kind": "decision", "run_id": decision["run_id"], "decision": deepcopy(decision)}
        if basis["evidence"] and (site := _source_site(row, 0)):
            scope["site"] = site
        yield scope, "/basis/decision", value
        return

    points = basis["evidence"]
    if code in CALL_RESULTS:
        indices = range(len(points))
    elif code in FIRST_SITE and points:
        indices = [0]
    elif code == "reachable_call_chain" and points:
        indices = [len(points) - 1]
    else:
        indices = []
    if indices:
        by_pointer = {case["evidence_pointer"]: case["case_ref"] for case in row.get("cases", [])}
        for i in indices:
            pointer = f"/basis/evidence/{i}"
            site = _source_site(row, i)
            scope = {"kind": "static_site", "site": site} if site else {"kind": "source_observation"}
            if "http_path" in basis:
                scope["http_path"] = deepcopy(basis["http_path"])
            if pointer in by_pointer:
                scope["case_ref"] = by_pointer[pointer]
            yield scope, pointer, value
        return

    if code in ("typed_call_absent", "unreachable_from_main"):
        scope = {"kind": "build_search"}
    elif condition["kind"] == "operation" and condition["parameters"]["state"] == "executed":
        scope = {"kind": "trace_run"}
        if "trace_scope" in row:
            scope["run_id"] = row["trace_scope"]["run_id"]
    elif condition["kind"] == "data_control":
        scope = {"kind": "experiment"}
        if "run_id" in row.get("experiment_scope", {}):
            scope["run_id"] = row["experiment_scope"]["run_id"]
    elif condition["kind"] == "environment":
        scope = {"kind": "target_context" if basis.get("observations") or not basis.get("build_parameters")
                 else "build_configuration"}
        if basis.get("build_parameters"):
            scope["build_parameters"] = list(basis["build_parameters"])
    else:
        scope = {"kind": "condition"}
    yield scope, "/basis", value


def _joint_observations(state, prefix, snapshot_id, facts):
    by_case = {f["scope"]["case_ref"]: f["fact_id"] for f in facts if "case_ref" in f["scope"]}
    observations = []
    for i, check in enumerate(state.get("joint_checks", [])):
        request = check["request"]
        reply = check.get("response")
        refs = request["cases"]
        valid = (request["snapshot_id"] == snapshot_id and all(case in by_case for case in refs)
                 and reply is not None and reply["request_id"] == request["request_id"]
                 and reply["snapshot_id"] == snapshot_id)
        ref = f"{prefix}/joint_checks/{i}"
        observation = {"check_ref": ref, "request_id": request["request_id"], "case_refs": list(refs),
                       "constraints_ref": ref + "/request/constraints", "value": "UNKNOWN"}
        if valid:
            observation["fact_ids"] = [by_case[case] for case in refs]
            observation["basis_ref"] = ref + "/response/basis"
            if reply["status"] in ("TRUE", "FALSE", "UNKNOWN"):
                observation["value"] = reply["status"]
        else:
            observation["uncertainty"] = "No correlated response for these cases in this snapshot"
        observations.append(observation)
    return observations


def build_fact_ledger(scenario, state, *, finding_index, scenario_index, snapshot_id):
    """Use *output* finding/scenario indices. Profile offsets remain on the source rows."""
    prefix = f"/analysis/findings/{finding_index}/scenarios/{scenario_index}"
    conditions = {condition["id"]: condition for condition in scenario["conditions"]}
    facts = []
    for index, row in enumerate(state["condition_results"]):
        condition = conditions[row["condition_id"]]
        result_ref = f"{prefix}/condition_results/{index}"
        annotations = {}
        if row.get("instance_ref"):
            annotations["instance_ref"] = row["instance_ref"]
            if "instance" in row["basis"]:
                annotations["instance_proof_ref"] = result_ref + "/basis/instance"
        for key in ("inspected_scope", "context_scope", "trace_scope", "experiment_scope"):
            if key in row:
                annotations[key] = deepcopy(row[key])
        bindings = row.get("request", {}).get("bindings")
        if bindings is not None:
            annotations["requested_bindings"] = [b["id"] for b in bindings]
        elif row.get("operation_binding"):
            annotations["requested_bindings"] = [row["operation_binding"]]
        mismatch = _identity_error(row, condition, snapshot_id)
        http_case = row["basis"].get("http_case")
        if http_case:
            if (http_case["snapshot_id"] != snapshot_id or http_case["request_id"] != row["request_id"]):
                mismatch = "The HTTP case belongs to another request or open snapshot"
            else:
                annotations["case_ref"] = http_case["case_ref"]
                annotations["seed_ref"] = result_ref + "/basis/http_case/seed"
        diagnostics = row.get("diagnostics", [])
        withheld = (row.get("completion") != "completed" or "effective_basis" in row
                    or row["value"] != row["status"] or any(d["code"] == "profile_hypothesis" for d in diagnostics))
        scopes = [({"kind": "unbound"}, "/basis", "UNKNOWN")] if mismatch else _row_scopes(row, condition)
        for n, (scope, pointer, value) in enumerate(scopes):
            effective = "UNKNOWN" if withheld or mismatch else value
            fact = {"fact_id": f"{snapshot_id}/{row['request_id']}/fact/{n}", "kind": condition["kind"],
                    "condition_id": row["condition_id"], "request_id": row["request_id"],
                    "snapshot_id": row["snapshot_id"], "reported_value": row["status"], "value": effective,
                    "handler": row.get("selected_handler"), "result_ref": result_ref,
                    "basis_ref": result_ref + "/basis", "proof_ref": result_ref + pointer,
                    "scope": scope if mismatch else {**annotations, **scope}}
            if mismatch:
                fact["uncertainty"] = mismatch
            elif effective == "UNKNOWN":
                if scope["kind"] == "trial" and not withheld:
                    fact["uncertainty"] = "This trial has no individually established blocking or refuting outcome"
                else:
                    reason = row.get("effective_basis", {}).get("reason")
                    if withheld and not reason and diagnostics:
                        reason = diagnostics[0].get("message")
                    fact["uncertainty"] = reason or scope.get("pair", {}).get("reason") or row["basis"]["reason"]
            facts.append(fact)
    observations = _joint_observations(state, prefix, snapshot_id, facts)
    ledger = {"snapshot_id": snapshot_id, "build_ref": "/analysis/build", "facts": facts,
              "joint_observations": observations}
    if not observations and len(conditions) > 1:
        # A missing exchange is distinct from Go rejecting a particular pair.
        # The logic tree determines which alternatives are necessary.
        diagnostic = state.get("joint_diagnostic", {})
        ledger["joint_gap"] = {
            "value": "UNKNOWN", "code": diagnostic.get("code", "no_joint_observation"),
            "reason": diagnostic.get("reason", "No joint check established a common execution variant for this profile formula"),
            "condition_results_ref": prefix + "/condition_results",
            "unresolved_fact_ids": [fact["fact_id"] for fact in facts if fact["value"] == "UNKNOWN"],
        }
        if "profile_pointer" in state:
            ledger["joint_gap"]["profile_logic_pointer"] = state["profile_pointer"] + "/logic"
    return ledger


def invariant_facts(ledger):
    """Supply build-wide facts for refutation, never evidence of a joint witness."""
    facts = {}
    for fact in ledger["facts"]:
        scope = fact["scope"]
        if fact["snapshot_id"] != ledger["snapshot_id"] or scope.get("instance_ref"):
            continue
        ident = fact["condition_id"]
        item = {key: fact[key] for key in ("value", "request_id", "fact_id", "proof_ref")}
        if (scope["kind"] in ("all_applicable_calls", "build_configuration", "build_package_graph", "build_component_absence")
                and fact["value"] in ("TRUE", "FALSE") and fact["handler"]):
            facts[ident] = item
            if fact["handler"] in {*ABSENCE_CODES, DOMAIN_ABSENCE_HANDLER, MODULE_ABSENCE_HANDLER} and fact["value"] == "FALSE":
                item["handler"] = fact["handler"]
        elif reason := (fact.get("uncertainty") or scope.get("coverage_gap")):
            facts.setdefault(ident, {**item, "value": "UNKNOWN", "reason": reason})
    return facts
