"""Plan independent condition observations against one open Go build snapshot."""

from itertools import chain

from .domain_predicates import UNDISPATCHED_KINDS
from .domain_observations import observe_domain_properties
from .domain_static import prove_absent_domain_bindings, static_domain_frames
from .analysis_protocol import (ProtocolError, UnsupportedOperation, matching_capabilities,
                                operation_request)
from .authorization_bindings import authorization_descriptor
from .engine import evaluate_scenario, scenario_sufficiency
from .exclusion_coverage import build_coverage_receipts
from .environment_bindings import environment_descriptor, environment_paths
from .go_runner import GoCheckError
from .joint_planner import check_joint_pairs
from .http_joint_planner import check_http_joint
from .http_instance_planner import check_instance_scenario, instance_template
from .observed_candidates import link_candidate_facts, observation_candidates
from .reviewed_inputs import SITE_FIELDS, linked_input_candidates, reviewed_frames
from .idna_inputs import inspect_host_inputs
from .scoped_facts import build_fact_ledger, condition_row, invariant_facts
from .ssh_server import observe_ssh_absence
from .yaml_input import observe_yaml_input
from .executable_scope import scope_disproof
from .linked_methods import linked_method_disproof, linked_present_sites
from .module_scope import observe_absent_module
from .property_bindings import property_descriptor
from .protection_bindings import protection_descriptor
from .repository_settings import (CONFLICT, CONFLICT_REASON, HANDLER as REPOSITORY_SETTING_HANDLER,
                                  UNRESOLVED, UNRESOLVED_REASON)
from .sequence_bindings import sequence_descriptor
from .value_bindings import control_descriptor, flow_descriptor
from .wire_protocol import PLANNER_PROFILE_PAIRS, UnsupportedGoSymbolOwner, project_condition, validate_response


def uses_snapshot_planner(profile):
    return profile is not None and (profile["schema_version"], profile["catalog_version"]) in PLANNER_PROFILE_PAIRS


def _handler(profile, scenario, condition, request, capabilities):
    if condition["kind"] == "operation":
        try:
            selector = operation_request(profile, scenario["id"], condition["id"],
                                         request_id=request["request_id"], project_ref=request["project_ref"])
        except UnsupportedOperation:
            return None
        matches = matching_capabilities(selector, capabilities, session=True)
    else:
        describe = {"data_property": property_descriptor, "configuration": property_descriptor,
                    "data_flow": flow_descriptor, "data_control": control_descriptor, "environment": environment_descriptor,
                    "authorization": authorization_descriptor, "sequence": sequence_descriptor,
                    "protection": protection_descriptor}.get(condition["kind"])
        if describe is None:
            return None
        descriptor = describe(request)
        matches = [cap for cap in capabilities if {k: v for k, v in cap.items() if k != "handler_id"} == descriptor]
    ids = {row["handler_id"] for row in matches}
    if len(ids) > 1:
        raise ProtocolError("Multiple registered handlers match the same condition")
    return next(iter(ids), None)


def _call_candidates(results):
    """Only a real call site can anchor a candidate. A snapshot identifies a build, not a path."""
    absent = {}
    unresolved = {}
    for row in results:
        per_instance = row.get("request", {}).get("condition", {}).get("kind") in ("authorization", "sequence", "protection")
        if row["value"] == "UNKNOWN" and row.get("operation_binding") is not None and not per_instance:
            scope_key = (row["snapshot_id"], row["operation_binding"])
            diagnostics = row.get("diagnostics")
            unresolved.setdefault(scope_key, {})[row["condition_id"]] = {
                "value": "UNKNOWN", "request_id": row["request_id"],
                "reason_code": diagnostics[0]["code"] if diagnostics else row["basis"]["code"]}
        if row["value"] != "FALSE" or row["basis"]["code"] not in ("typed_call_absent", "declaring_package_absent"):
            continue
        scope = row.get("inspected_scope", {})
        fact = {"value": "FALSE", "request_id": row["request_id"]}
        if scope.get("snapshot_id") != row["snapshot_id"] or scope.get("covers_typed_build") is not True:
            fact.update(value="UNKNOWN", reason_code="incomplete_call_scope",
                        reason="The scan does not cover all potential call sites in the selected executable build")
        absent.setdefault(row["snapshot_id"], {})[row["condition_id"]] = fact
    candidates = {}
    for row in results:
        code = row["basis"]["code"]
        if row["value"] == "UNKNOWN":
            continue
        evidence = row["basis"]["evidence"]
        class_field = next((name for name in ("class_property", "parser_class") if name in row["basis"]), None)
        class_proof = row["basis"].get(class_field)
        if class_proof and code in ("class_property_known", "parser_class_known"):
            index = class_proof["target_evidence"]
            sites = [(index, evidence[index])]
        elif code in ("local_string_flow", "local_string_no_flow", "local_string_changed",
                    "property_value_known", "configuration_state_known", "http_argument_identity",
                    "http_argument_independent", "http_argument_influence") and evidence:
            # The first location identifies the particular target call, including for a negative observation.
            sites = [(0, evidence[0])]
        elif row["value"] != "TRUE":
            continue
        elif code == "reachable_call_chain" and evidence:
            # Earlier positions explain the route from main. Only the final call is the subject.
            sites = [(len(evidence) - 1, evidence[-1])]
        elif code in ("typed_call_present", "typed_argument_match"):
            sites = enumerate(evidence)
        else:
            continue
        binding = row["operation_binding"]
        for index, location in sites:
            if "sha256" in location:
                key = (row["snapshot_id"], binding, location["file"], location["sha256"],
                       location["line"], location["column"])
                if "http_path" in row["basis"]:
                    key += (row["basis"]["http_path"]["path_id"],)
                elif class_proof:
                    # Keep separate argument paths at a shared physical site.
                    key += (class_proof["path_id"],)
            else:
                # The protocol permits an observation without a file digest.
                # It identifies only its own case, even if coordinates match.
                key = (row["request_id"], index)
            if key not in candidates:
                facts = {**absent.get(row["snapshot_id"], {}), **unresolved.get((row["snapshot_id"], binding), {})}
                candidates[key] = {"candidate_id": f"{row['request_id']}/call/{index}",
                                   "snapshot_id": row["snapshot_id"], "operation_binding": binding,
                                   "call": location, "facts": facts,
                                   "joint_feasibility": "UNKNOWN"}
                if "http_path" in row["basis"]:
                    candidates[key]["http_path_id"] = row["basis"]["http_path"]["path_id"]
                if class_proof:
                    candidates[key]["argument_path_id"] = class_proof["path_id"]
            candidates[key]["facts"][row["condition_id"]] = {
                "value": row["value"], "request_id": row["request_id"],
                "evidence_pointer": f"/basis/{class_field}" if class_proof else f"/basis/evidence/{index}"}
    # One native access decision identifies a call instance. A static candidate
    # at that site can reference it, but cannot generalize it to every run.
    for row in results:
        decision = row["basis"].get("decision")
        if not decision or not row["basis"]["evidence"]:
            continue
        point = row["basis"]["evidence"][0]
        key = (row["snapshot_id"], row.get("operation_binding"), point["file"], point.get("sha256"),
               point["line"], point["column"])
        if key in candidates:
            candidates[key].setdefault("observed_decisions", []).append({
                "request_id": row["request_id"], "condition_id": row["condition_id"],
                "run_id": decision["run_id"], "instance_id": decision["instance_id"]})
    return list(candidates.values())


def _observe_build_packages(profile, scenario, condition, result, selection, session):
    """A package inventory can refute inclusion across the build, never witness execution."""
    requested = condition["parameters"]["expected"]["literal"]
    modules = {c["name"] for c in profile["components"]
               if c["id"] in scenario["component_refs"] and c["ecosystem"] == "Go"}
    graph = session.runner.build_package_graph
    roots = set(session.operation_scope["initial_packages"])
    snapshot_packages = roots.union(session.operation_scope["outside_initial_packages"])
    packages = graph["packages"]
    issue = graph.get("error")
    if not issue and (not roots or roots != graph["roots"] or packages.keys() != snapshot_packages):
        issue = "The selected roots or dependency graph differ between go list and the typed snapshot"
    scope = {"snapshot_id": session.snapshot_id, "project_ref": session.project_ref, "build_ref": "/analysis/build",
             "command_ref": graph["command_ref"], "dependencies": True, "tests": False, "complete": not issue,
             "package_count": len(packages), "component_modules": sorted(modules), "requested_packages": requested}
    if issue:
        value, code, reason = "UNKNOWN", "package_graph_incomplete", issue
    else:
        matched = sorted(path for path in requested if packages.get(path) in modules)
        scope["matched_packages"] = matched
        if matched:
            value, code = "TRUE", "build_package_present"
            reason = "The selected build contains these exact packages: " + ", ".join(matched)
        else:
            value, code = "FALSE", "build_package_absent"
            reason = "No requested import path from the selected component occurs in the complete build graph"
    result.update(selected_handler="go.build.packages", status=value, value=value, completion="completed",
                  basis={"code": code, "reason": reason, "evidence": []}, inspected_scope=scope)
    _withhold_hypothesis(condition, result, selection)


def _withhold_hypothesis(condition, result, selection, *, retain_setting_result=False):
    if condition["support"]["basis"] == "hypothesis":
        if not retain_setting_result:
            result["value"] = "UNKNOWN"
        result.setdefault("diagnostics", []).append({
            "code": "profile_hypothesis", "path": selection["path"], "pointer": result["profile_pointer"] + "/support/basis",
            "message": "The role of the observed condition is hypothetical"})


def _observe_condition(profile, scenario, condition, result, selection, session, *, instance_ref=None):
    if condition["kind"] == "environment" and condition["parameters"]["feature"] == "go.build.os":
        parameters = condition["parameters"]
        from .profile_resources import load_resources
        _, catalog = load_resources(profile["schema_version"], profile["catalog_version"])
        actual = session.runner.config.get("GOOS")
        expected = parameters["expected"]["literal"]
        if actual in catalog["features"]["go.build.os"]["values"]:
            matches = (actual == expected) == (parameters["operator"] == "eq")
            value = "TRUE" if matches else "FALSE"
            code, reason = "build_goos_known", f"GOOS={actual} in the selected Go build snapshot"
        else:
            value, code = "UNKNOWN", "build_goos_unavailable"
            reason = "The selected build snapshot has no recognized GOOS"
        result.update(selected_handler="go.build.os", status=value, value=value, completion="completed",
                      inspected_scope={"snapshot_id": session.snapshot_id, "build_ref": "/analysis/build",
                                       "project_ref": session.project_ref, "GOOS": actual},
                      basis={"code": code, "reason": reason, "build_parameters": ["GOOS"], "evidence": []})
        _withhold_hypothesis(condition, result, selection)
        return
    if condition["kind"] == "environment" and condition["parameters"]["feature"] == "go.build.packages":
        _observe_build_packages(profile, scenario, condition, result, selection, session)
        return
    search_settings = (condition["kind"] in ("environment", "configuration")
                       and getattr(getattr(session, "runner", None), "search_repository_settings", False) is True)
    external = None
    trace = getattr(session, "trace_info", None)
    uses_trace = condition["kind"] == "sequence" or (condition["kind"] == "operation" and condition["parameters"]["state"] == "executed")
    if uses_trace and isinstance(trace, dict):
        external = [{"kind": "trace", "snapshot_id": session.snapshot_id, "sha256": trace["sha256"]}]
        result["trace_scope"] = {"run_id": trace["run_id"], "build_id": trace["build_id"],
                                 "trace_pointer": "/analysis/trace", "trace_sha256": trace["sha256"]}
        result["trace_scope"].update({k: trace[k] for k in ("target_id", "raw_sha256") if k in trace})
        if "snapshot_id" in trace:
            result["trace_scope"]["source_snapshot_id"] = trace["snapshot_id"]
    experiment = getattr(session, "control_info", None)
    if condition["kind"] == "data_control" and isinstance(experiment, dict):
        external = [{"kind": "context", "snapshot_id": session.snapshot_id, "sha256": experiment["sha256"]}]
        result["experiment_scope"] = {"experiment_pointer": "/analysis/control_experiment",
                                      "document_sha256": experiment["sha256"], "build_id": experiment["build_id"]}
        result["experiment_scope"].update({k: experiment[k] for k in (
            "run_id", "source_domain", "target_domain", "complete", "isolated", "fixed_controls_id",
            "target_id", "raw_sha256") if k in experiment})
        if "snapshot_id" in experiment:
            result["experiment_scope"]["source_snapshot_id"] = experiment["snapshot_id"]
    target_info = getattr(session, "context_info", None)
    uses_context = condition["kind"] in ("environment", "authorization", "protection")
    if uses_context and isinstance(target_info, dict):
        external = [{"kind": "context", "snapshot_id": session.snapshot_id, "sha256": target_info["sha256"]}]
        result["context_scope"] = {k: target_info[k] for k in (
            "target_id", "build_id", "configuration_id", "snapshot_id", "sha256")}
    try:
        request = project_condition(profile, scenario["id"], condition["id"],
                                    request_id=result["request_id"], snapshot_id=session.snapshot_id,
                                    project_ref=session.project_ref, external_refs=external)
    except UnsupportedGoSymbolOwner as exc:
        if search_settings:
            _repository_setting_fallback(result, session, detail=str(exc))
            _withhold_hypothesis(condition, result, selection, retain_setting_result=True)
            return
        result.update(completion="not_dispatched", basis={
            "code": "go_pseudo_module_symbol_unhandled", "symbols": exc.selectors, "evidence": [], "reason": str(exc)})
        return
    if instance_ref is not None:
        request["instance_ref"] = instance_ref
    http_control = (condition["kind"] == "data_control"
                    and (control_descriptor(request) or {}).get("binding", {}).get("source") == "http_request_input")
    if http_control:
        request.pop("external_refs", None)
        result.pop("experiment_scope", None)
    handler = _handler(profile, scenario, condition, request, session.capabilities)
    result["selected_handler"] = handler
    if condition["kind"] == "operation":
        result["operation_binding"] = condition["parameters"]["subject"]
        if condition["parameters"]["state"] in ("reachable", "executed"):
            result["request"] = request
    elif condition["kind"] == "sequence":
        result["request"] = request
    elif uses_context or condition["kind"] in ("data_property", "configuration", "data_flow", "data_control"):
        at = condition["parameters"]["at"]
        if any(binding["id"] == at and binding["kind"] == "operation" for binding in request["bindings"]):
            result["operation_binding"] = at
        result["request"] = request
    if handler is None and instance_ref is None:
        response = {key: request[key] for key in ("protocol_version", "request_id", "snapshot_id")}
        response.update(status="UNKNOWN", basis={"code": "unsupported", "evidence": [],
                        "reason": "No registered capability matches the selected condition and binding"})
        validate_response(response, request)
    else:
        try:
            response = session.check_request(request)
        except GoCheckError as exc:
            # This ERROR reply passed correlation. Preserve it as an actual
            # response, distinct from getting no reply at all.
            result.update(exc.response, value="UNKNOWN", completion="completed")
            raise
    observed_call = response["status"] == "TRUE" and response["basis"]["code"] == "typed_call_present"
    missing_call = (response["status"] in ("UNKNOWN", "FALSE")
                    and response["basis"]["code"] in ("typed_call_absent", "dynamic_call_target"))
    if (handler == "operation.present" and instance_ref is None and (observed_call or missing_call)
            and "call_coverage" not in response["basis"]):
        sites = linked_present_sites(profile, scenario, condition, session)
        original_sites = response["basis"]["evidence"] if observed_call else []
        seen = {tuple(p.get(k) for k in SITE_FIELDS) for p in original_sites}
        sites = [p for p in sites if tuple(p.get(k) for k in SITE_FIELDS) not in seen]
        if sites:
            result["analyzer_response"] = response
            result["inspected_scope"] = {"snapshot_id": session.snapshot_id, "covers_typed_build": False,
                                         "proof_ref": f"/analysis/commands/{session.runner.commands.index(session.record)}/executable_scope/proof/inline_calls"}
            response = {**response, "status": "TRUE", "basis": {**(response["basis"] if observed_call else {}),
                "code": "typed_call_present", "reason": "The selected build contains typed calls, including sites corroborated by compiled inline code",
                "evidence": [*original_sites, *sites]}}
    result.update(response, value=response["status"], completion="completed")
    # Keep the actual correlated Go response, including its missing-input basis.
    # The effective observation records why the requested input was unavailable.
    build_only = (response["status"] in ("TRUE", "FALSE") and response["basis"].get("build_parameters")
                  and not response["basis"].get("observations"))
    external_kind = ("trace" if uses_trace
                     else "control_experiment" if condition["kind"] == "data_control" and not http_control
                     else "context" if uses_context and not build_only else None)
    problem = getattr(session, "observation_errors", {}).get(external_kind) if external_kind else None
    if problem is not None:
        result.update(value="UNKNOWN", effective_basis={"code": problem["code"], "reason": problem["message"],
                      "path": problem["path"], "pointer": f"/analysis/{external_kind}/diagnostic"},
                      diagnostics=[problem])
    if search_settings and not build_only:
        _repository_setting(condition, request, result, response, session)
    _withhold_hypothesis(condition, result, selection, retain_setting_result=search_settings)
    if "call_coverage" in response["basis"]:
        result["request"] = request
        coverage = response["basis"]["call_coverage"]
        result["inspected_scope"] = {"snapshot_id": session.snapshot_id, "project_ref": session.project_ref,
                                     "build_ref": "/analysis/build", "covers_typed_build": True,
                                     "operation_binding": result["operation_binding"],
                                     "packages": coverage["packages"], "tests": False}
        if response["basis"]["code"] == "declaring_package_absent":
            graph = session.runner.build_package_graph
            roots = set(session.operation_scope["initial_packages"])
            loaded = roots.union(session.operation_scope["outside_initial_packages"])
            issue = graph.get("error")
            if not issue and coverage["package"] in graph["packages"]:
                issue = "The declaring package occurs in the dependency graph returned by go list"
            elif not issue and (graph["roots"] != roots or set(graph["packages"]) != loaded):
                issue = "The package graph from go list differs from the open typed snapshot"
            result["inspected_scope"].update(declaring_package=coverage["package"], dependencies=True,
                                             package_count=len(graph["packages"]), command_ref=graph["command_ref"],
                                             covers_typed_build=not issue)
            if issue:
                result["value"] = "UNKNOWN"
                result.setdefault("effective_basis", {"code": "package_graph_incomplete", "reason": issue})
    elif response["basis"]["code"] == "typed_call_absent":
        result["inspected_scope"] = {**session.operation_scope, "snapshot_id": session.snapshot_id,
                                     "project_ref": session.project_ref, "build_ref": "/analysis/build",
                                     "packages": "initial packages", "tests": False, "dependencies": False}
    elif response["basis"]["code"] == "unreachable_from_main":
        result["inspected_scope"] = {"snapshot_id": session.snapshot_id, "project_ref": session.project_ref,
                                     "build_ref": "/analysis/build", "entry": "selected main after initialization",
                                     "checked_functions": list(dict.fromkeys(e["function"] for e in response["basis"]["evidence"]))}
    elif condition["kind"] == "data_flow" and response["basis"]["code"] in (
            "local_string_flow", "local_string_no_flow", "local_string_changed"):
        params = condition["parameters"]
        result["inspected_scope"] = {"snapshot_id": session.snapshot_id, "source_binding": params["from"],
                                     "argument_binding": params["to"], "operation_binding": params["at"],
                                     "call_pointer": "/basis/evidence/0"}
    elif any(name in response["basis"] for name in ("class_property", "parser_class")):
        field = next(name for name in ("class_property", "parser_class") if name in response["basis"])
        proof = response["basis"][field]
        result["inspected_scope"] = {"snapshot_id": session.snapshot_id,
                                     "subject_binding": condition["parameters"]["subject"],
                                     "operation_binding": condition["parameters"]["at"],
                                     "call_pointer": f"/basis/evidence/{proof['target_evidence']}",
                                     "argument_pointer": f"/basis/evidence/{proof['argument_evidence']}",
                                     "class_proof_pointer": f"/basis/{field}",
                                     "interpretation": proof["interpretation"],
                                     "path_id": proof["path_id"], "scope": proof["scope"]}
    elif response["basis"]["code"] in ("property_value_known", "configuration_state_known"):
        result["inspected_scope"] = {"snapshot_id": session.snapshot_id,
                                     "subject_binding": condition["parameters"]["subject"],
                                     "operation_binding": condition["parameters"]["at"],
                                     "call_pointer": "/basis/evidence/0"}


def _repository_setting(condition, request, result, response, session):
    if (condition["kind"] == "environment" and not response["basis"].get("build_parameters")
            and environment_paths(request)):
        value, basis = session.runner.repository_settings.check(request)
        result.update(status=value, value=value, basis=basis, analyzer_response=response,
                      selected_handler=REPOSITORY_SETTING_HANDLER,
                      inspected_scope={"snapshot_id": session.snapshot_id, "kind": "repository",
                                       "directory": session.project_ref["directory"]})
    elif response["status"] == "UNKNOWN":
        _repository_setting_fallback(result, session, response=response)


def _repository_setting_fallback(result, session, *, response=None, detail=None):
    native_basis = response["basis"] if response is not None else {}
    conflict = native_basis.get("code") == "configuration_state_conflict"
    value, code, reason = ("UNKNOWN", CONFLICT, CONFLICT_REASON) if conflict else ("FALSE", UNRESOLVED, UNRESOLVED_REASON)
    basis = {"code": code, "reason": reason, "evidence": native_basis.get("evidence", [])}
    if detail:
        basis["detail"] = detail
    result.update(status=value, value=value, completion="completed", basis=basis,
                  selected_handler=result.get("selected_handler") or REPOSITORY_SETTING_HANDLER,
                  inspected_scope={"snapshot_id": session.snapshot_id, "kind": "repository",
                                   "directory": session.project_ref["directory"]})
    if response is not None:
        result["analyzer_response"] = response


def _condition_rows(scenario, scenario_index, finding_index, snapshot_id):
    return [condition_row(c, i, f"/scenarios/{scenario_index}",
                          f"finding-{finding_index}/scenario-{scenario_index}/condition-{i}", snapshot_id)
            for i, c in enumerate(scenario["conditions"])]


def check_legacy_invariants(profile, scenario_index, finding_index, selection, session, state, result_index, gaps):
    """Supplement legacy per-call observations with independently scoped negative proofs."""
    if not getattr(session, "call_coverage", False):
        return {}
    scenario = profile["scenarios"][scenario_index]
    results = []
    rows = _condition_rows(scenario, scenario_index, finding_index, session.snapshot_id)
    for condition, row in zip(scenario["conditions"], rows, strict=True):
        if (scenario["id"], condition["id"]) in gaps:
            continue
        if condition["kind"] != "configuration" and not (
                condition["kind"] == "operation" and condition["parameters"]["state"] in {"reachable", "present", "executed"}):
            continue
        _observe_condition(profile, scenario, condition, row, selection, session)
        results.append(row)
    if not results:
        return {}
    state["condition_results"] = results
    ledger = build_fact_ledger(scenario, state, finding_index=finding_index,
                               scenario_index=result_index, snapshot_id=session.snapshot_id)
    state["fact_ledger"] = ledger
    return invariant_facts(ledger)


def check_scenario(profile, scenario_index, finding_index, selection, applicability, session, *, state=None,
                   result_index=None, projection_gaps=None):
    scenario = profile["scenarios"][scenario_index]
    pointer = f"/scenarios/{scenario_index}"
    if state is None:
        state = {}
    template = instance_template(profile, scenario, session, f"finding-{finding_index}/scenario-{scenario_index}",
                                 projection_gaps=projection_gaps)
    if template is not None:
        return check_instance_scenario(profile, scenario_index, finding_index, selection, applicability, session,
            state=state, result_index=result_index, projection_gaps=projection_gaps, template=template, observe=_observe_condition)
    results = _condition_rows(scenario, scenario_index, finding_index, session.snapshot_id)
    state.update(profile_pointer=pointer, condition_results=results,
                 collection_mode="projected_registry" if projection_gaps is not None else "registry")
    candidates = None
    executable_disproof = None
    check_linked = False
    linked_inputs = []
    try:
        for condition, result in zip(scenario["conditions"], results, strict=True):
            if condition["kind"] in UNDISPATCHED_KINDS:
                if not projection_gaps or (scenario["id"], condition["id"]) not in projection_gaps:
                    observe_ssh_absence(profile, scenario, condition, result, session)
                    observe_yaml_input(profile, scenario, condition, result, session)
                    if result["completion"] == "completed":
                        _withhold_hypothesis(condition, result, selection)
                continue
            if projection_gaps is not None and (scenario["id"], condition["id"]) in projection_gaps:
                gap = projection_gaps[scenario["id"], condition["id"]]
                if isinstance(gap, dict):
                    basis = {"code": gap["code"], "evidence": [], "reason": gap["reason"]}
                    result["unsupported_property"] = gap["parameters"]
                    result["diagnostics"] = [{"code": gap["code"], "path": selection["path"],
                        "pointer": result["profile_pointer"] + "/parameters/expected/literal",
                        "message": gap["reason"]}]
                    result["operation_binding"] = condition["parameters"].get("at")
                else:
                    basis = {"code": "unsupported_profile_form", "evidence": [], "reason": gap}
                result.update(completion="not_dispatched",
                              basis=basis)
                continue
            _observe_condition(profile, scenario, condition, result, selection, session)
    except (ValueError, OSError, KeyError, TypeError) as exc:
        if result["completion"] != "completed":
            result.update(completion="interrupted",
                          basis={"code": "check_interrupted", "reason": str(exc), "evidence": []})
        raise
    else:
        _annotate_xpath_comparison(scenario, results)
        if not projection_gaps and applicability != "FALSE":
            linked_inputs = inspect_host_inputs(profile, scenario, results, session)
            linked_inputs.extend(reviewed_frames(profile, scenario, selection, session))
            observe_domain_properties(profile, scenario, results, session,
                                      chain(static_domain_frames(scenario, session, profile), linked_inputs))
            prove_absent_domain_bindings(scenario, results, session)
            for condition, row in zip(scenario["conditions"], results, strict=True):
                if condition["kind"] == "domain_property" and row["basis"]["code"].startswith("domain_"):
                    _withhold_hypothesis(condition, row, selection)
            observe_absent_module(profile, scenario, results, session)
        candidates = _call_candidates(results)
        check_joint_pairs(scenario, results, session, state, candidates, f"finding-{finding_index}/scenario-{scenario_index}")
        check_http_joint(scenario, results, session, state, candidates, f"finding-{finding_index}/scenario-{scenario_index}")
        if applicability == "TRUE" and not projection_gaps:
            executable_disproof = scope_disproof(profile, scenario, session)
            check_linked = executable_disproof is None
    finally:
        if candidates is None:
            candidates = _call_candidates(results)
        ledger = build_fact_ledger(scenario, state, finding_index=finding_index,
                                   scenario_index=scenario_index if result_index is None else result_index,
                                   snapshot_id=session.snapshot_id)
        state["fact_ledger"] = ledger
        link_candidate_facts(ledger, candidates)
        sufficiency = scenario_sufficiency(selection, scenario["id"])
        if linked_inputs and sufficiency and sufficiency.get("status") == "passed":
            candidates.extend(linked_input_candidates(ledger, linked_inputs, scenario["logic"]))
        coverage = build_coverage_receipts(profile, scenario, pointer, results, ledger, session)
        if check_linked:
            executable_disproof = linked_method_disproof(profile, scenario, session, results,
                                                         coverage=coverage, pointer=pointer + "/logic")
        state.update(evaluate_scenario(scenario, candidates, observed_candidates=observation_candidates(ledger),
                                       positive_sufficiency=sufficiency,
                                       exclusion_coverage=coverage,
                                       joint_observations=ledger["joint_observations"],
                                       executable_disproof=executable_disproof,
                                       applicability=applicability, scenario_pointer=pointer,
                                       invariant_facts=invariant_facts(ledger)))
    return state


def _annotate_xpath_comparison(scenario, rows):
    bindings = {b["id"]: b["selector"] for b in scenario["bindings"]}
    contracts = {}
    for row in rows:
        for point in row["basis"]["evidence"]:
            if (point.get("function") == "(*github.com/antchfx/xpath.logicalQuery).Select"
                    and point.get("detail", "").startswith("xpath_logical_result_type/v1:")):
                contracts[row.get("operation_binding")] = point
    if not contracts:
        return
    for condition, row in zip(scenario["conditions"], rows, strict=True):
        p = condition["parameters"]
        if (condition["kind"] != "domain_property" or row["completion"] != "not_dispatched"
                or p.get("property") not in {"xpath.selection.result_kind", "xpath.selection.boolean_result"}):
            continue
        obj = bindings[p["subject"]]
        evidence = contracts.get(obj.get("context"))
        if obj.get("type") != "xpath.selection" or not evidence:
            continue
        row.update(selected_handler="xpath.comparison_result", completion="completed",
                   basis={"code": "xpath_selection_unresolved", "evidence": [evidence],
                          "reason": "The audited comparison returns a boolean on normal completion. "
                                    "No joint observation establishes evaluation of this selection "
                                    "on the application's document or its boolean value."})
