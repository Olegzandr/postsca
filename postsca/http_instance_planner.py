"""Keep bounded call enumeration, scoped observations and logical variants separate."""
from copy import deepcopy

from .domain_predicates import UNDISPATCHED_KINDS
from .domain_observations import observe_domain_properties
from .domain_static import static_domain_frames
from .engine import evaluate_logic, evaluate_scenario, scenario_sufficiency
from .http_joint_planner import check_http_joint
from .http_joint_protocol import selected_http_case
from .observed_candidates import link_candidate_facts, observation_candidates
from .scoped_facts import build_fact_ledger, condition_row, invariant_facts
from .wire_protocol import project_condition


def instance_template(profile, scenario, session, prefix, *, projection_gaps=None):
    """The new slice needs one profiled operation and a supported argument check.

    Other registries keep their existing path. Unsupported properties of this
    same call remain independent UNKNOWN leaves; they never widen completeness.
    """
    if getattr(session, "http_instances", False) is not True:
        return None
    pseudo = {c["id"] for c in profile["components"] if c["name"] in {"stdlib", "toolchain"} and c["ecosystem"] == "Go"}
    if any(b["selector"].get("component") in pseudo for b in scenario["bindings"]):
        return None
    # A legacy projection can retain unsupported source-language statements.
    # Do not serialize those statements merely to decide whether enumeration
    # applies. The ordinary planner records each declared gap and dispatches
    # the independent, projectable conditions without claiming complete search.
    if any((scenario["id"], condition["id"]) in (projection_gaps or {})
           for condition in scenario["conditions"]):
        return None
    reachable = []
    argument = False
    operations = set()
    for condition in scenario["conditions"]:
        if condition["kind"] in UNDISPATCHED_KINDS:
            continue
        params = condition["parameters"]
        if condition["kind"] == "operation":
            if params.get("state") != "reachable":
                return None
            operations.add(params["subject"])
            reachable.append(condition)
        elif condition["kind"] in ("data_control", "data_property"):
            operations.add(params.get("at"))
        else:
            return None
        request = project_condition(profile, scenario["id"], condition["id"],
            request_id=prefix + "/enumerate", snapshot_id=session.snapshot_id,
            project_ref=session.project_ref)
        supported = selected_http_case(request)
        argument |= supported is not None and supported[0] != "reachable"
    if len(operations) != 1 or None in operations or not reachable or not argument:
        return None
    return project_condition(profile, scenario["id"], reachable[0]["id"],
        request_id=prefix + "/enumerate", snapshot_id=session.snapshot_id,
        project_ref=session.project_ref)


def check_instance_scenario(profile, scenario_index, finding_index, selection, applicability, session,
                            *, state, result_index, projection_gaps, template, observe):
    scenario = profile["scenarios"][scenario_index]
    pointer = f"/scenarios/{scenario_index}"
    prefix = f"finding-{finding_index}/scenario-{scenario_index}"
    state.update(profile_pointer=pointer, condition_results=[],
                 collection_mode="projected_registry" if projection_gaps is not None else "registry",
                 instance_search={"request": None, "response": None, "completion": "not_started"})
    candidates, groups = [], []
    enumeration = None
    finished = False
    search = state["instance_search"]
    report_index = scenario_index if result_index is None else result_index
    enumeration_ref = f"/analysis/findings/{finding_index}/scenarios/{report_index}/instance_search/response/basis/instances"
    called_ids = {c["id"]: "FALSE" for c in scenario["conditions"] if c["kind"] == "operation"
                  and c["parameters"]["state"] == "reachable"
                  and c["parameters"]["subject"] == template["condition"]["parameters"]["subject"]
                  and c["support"]["basis"] != "hypothesis"}
    # Expose exactly the query which will be sent, including the actual limits.
    request = deepcopy(template)
    request["query"] = "http_instances"
    limits = getattr(session, "instance_limits", None)
    if isinstance(limits, dict):
        request["limits"] = dict(limits)
    search["request"] = request
    current = None
    try:
        response = session.check_request(request)
        search.update(response=response, completion="completed")
        enumeration = response["basis"]["instances"]
        records = enumeration["instances"]
        # All rows and candidates exist before dispatch. EOF cannot erase the
        # processed prefix or silently discard unvisited instances.
        for record in records:
            ordinal = record["ordinal"]
            rows = [condition_row(c, i, pointer, f"{prefix}/instance-{ordinal}/condition-{i}", session.snapshot_id, record)
                    for i, c in enumerate(scenario["conditions"])]
            state["condition_results"].extend(rows)
            seed = record.get("seed")
            candidate = {"candidate_id": f"{prefix}/instance-{ordinal}", "snapshot_id": session.snapshot_id,
                         "instance_ref": record["instance_ref"], "instance_ordinal": ordinal,
                         "instance_scope": record["scope"], "operation_binding": template["condition"]["parameters"]["subject"],
                         "call_site": deepcopy(record["call"]), "facts": {}, "joint_feasibility": "UNKNOWN",
                         "joint_reason": "Call identity does not by itself establish the joint property witness"}
            if seed is not None:
                candidate["http_path_id"] = seed["path_id"]
            candidates.append(candidate)
            groups.append((record, rows, candidate))
        if not records:
            # Preserve independent diagnostics/absence observations as before;
            # there is no argument instance onto which they could be projected.
            rows = [condition_row(c, i, pointer, f"{prefix}/condition-{i}", session.snapshot_id)
                    for i, c in enumerate(scenario["conditions"])]
            state["condition_results"].extend(rows)
            groups.append((None, rows, None))
        for record, rows, candidate in groups:
            for condition, row in zip(scenario["conditions"], rows, strict=True):
                current = row
                if condition["kind"] in UNDISPATCHED_KINDS:
                    continue
                gap = (projection_gaps or {}).get((scenario["id"], condition["id"]))
                if gap is not None:
                    reason = gap.get("reason", "Unsupported profile form") if isinstance(gap, dict) else gap
                    row.update(completion="not_dispatched", basis={"code": "unsupported_profile_form",
                                                                  "reason": reason, "evidence": []})
                elif (not records and enumeration["search_complete"] and enumeration["states_complete"]
                      and condition["id"] in called_ids):
                    # The correlated enumeration itself answers this condition. Keep the
                    # original query and receipt address rather than inventing another Go reply.
                    row.update(status="FALSE", value="FALSE", completion="completed",
                               operation_binding=condition["parameters"]["subject"], selected_handler="http_instances",
                               basis={"code": "complete_empty_call_search", "evidence": [],
                                      "reason": "The completed operation search found no reachable call in this build and model.",
                                      "enumeration_ref": enumeration_ref, "enumeration_request_id": request["request_id"]})
                else:
                    observe(profile, scenario, condition, row, selection, session,
                            instance_ref=record["instance_ref"] if record else None)
            if record is not None:
                start = len(candidates)
                try:
                    check_http_joint(scenario, rows, session, state, candidates,
                                     f"{prefix}/instance-{record['ordinal']}")
                finally:
                    for variant in candidates[start:]:
                        variant.update(instance_ref=record["instance_ref"], instance_ordinal=record["ordinal"],
                                       instance_candidate_id=candidate["candidate_id"], instance_scope=record["scope"])
        if applicability != "FALSE" and not projection_gaps:
            domain_rows = [condition_row(c, i, pointer, f"{prefix}/domain/condition-{i}", session.snapshot_id)
                           for i, c in enumerate(scenario["conditions"])]
            observe_domain_properties(profile, scenario, domain_rows, session, static_domain_frames(scenario, session, profile))
            state["condition_results"].extend(row for c, row in zip(scenario["conditions"], domain_rows, strict=True)
                                              if row["basis"].get("object_observations")
                                              and c["support"]["basis"] != "hypothesis")
        finished = True
    except (ValueError, OSError, KeyError, TypeError) as exc:
        if search["completion"] != "completed":
            search.update(completion="interrupted", diagnostic={"code": "enumeration_interrupted", "reason": str(exc)})
        elif current is not None and current["completion"] not in ("completed", "not_dispatched"):
            current.update(completion="interrupted", basis={"code": "check_interrupted", "reason": str(exc), "evidence": []})
        raise
    finally:
        for record, rows, candidate in groups:
            if candidate is not None:
                candidate["facts"] = {row["condition_id"]: {"value": row["value"], "request_id": row["request_id"],
                    "instance_ref": record["instance_ref"]} for row in rows}
        ledger = build_fact_ledger(scenario, state, finding_index=finding_index,
            scenario_index=scenario_index if result_index is None else result_index, snapshot_id=session.snapshot_id)
        state["fact_ledger"] = ledger
        link_candidate_facts(ledger, candidates)
        complete_search = bool(enumeration and enumeration["search_complete"])
        complete_states = bool(enumeration and enumeration["states_complete"] and finished)
        # Completeness tied to this operation cannot cover an independent logical alternative.
        if scenario.get("constraints") or evaluate_logic(scenario["logic"], called_ids) != "FALSE":
            complete_states = False
        state["completeness"] = {"search_complete": complete_search, "states_complete": complete_states,
            "enumeration_ref": enumeration_ref,
            "condition_checks_finished": finished, "additional_constraints_supported": not bool(scenario.get("constraints")),
            "scope": "Only the enumerated operation and the recorded conditional model; profile coverage is independent"}
        # These are complete per-instance fact maps, not independently grouped
        # scalar observations. The old engine receives the actual proof flags.
        state.update(evaluate_scenario(scenario, candidates, applicability=applicability,
                     positive_sufficiency=scenario_sufficiency(selection, scenario["id"]),
                     scenario_pointer=pointer, search_complete=complete_search, states_complete=complete_states,
                     observed_candidates=[item for item in observation_candidates(ledger)
                                          if item["scope_kind"] == "domain_object_instance"],
                     invariant_facts=invariant_facts(ledger), joint_observations=ledger["joint_observations"]))
    return state
