"""Select proved positive alternatives; ask Go to establish their common HTTP seed.

Formula truth, case compatibility and search completeness remain separate. This
planner never makes a joint result from matching paths, coordinates or TRUEs.
"""
from itertools import product

from .go_runner import GoCheckError
from .wire_protocol import joint_request


MAX_ALTERNATIVES = 64


def positive_alternatives(expression, rows, build_members=()):
    """Bounded sufficient leaf sets for all/any; an unsupported branch is not required.

    Negation is deliberately not implemented as a positive proof constructor.
    In particular not UNKNOWN stays UNKNOWN in the unchanged verdict engine.
    Exceeding the bound loses completeness, never a retained positive witness.
    """
    by_id = {row["condition_id"]: row for row in rows}

    def choices(node):
        if "condition" in node:
            name = node["condition"]
            row = by_id.get(name, {})
            if (row.get("value") == row.get("status") == "TRUE"
                    and row.get("completion") == "completed"
                    and (row.get("basis", {}).get("http_case") or name in build_members)
                    and "effective_basis" not in row
                    and not any(d.get("code") == "profile_hypothesis" for d in row.get("diagnostics", []))):
                return [(name,)]
            return []
        if "any" in node:
            return [choice for child in node["any"] for choice in choices(child)][:MAX_ALTERNATIVES]
        if "all" in node:
            combinations = [()]
            for child in node["all"]:
                next_choices = choices(child)
                combinations = list(dict.fromkeys(
                    tuple(dict.fromkeys((*a, *b))) for a, b in product(combinations, next_choices)))[:MAX_ALTERNATIVES]
                if not combinations:
                    break
            return combinations
        return []

    return list(dict.fromkeys(choices(expression)))


def _proof_pointer(row):
    basis = row["basis"]
    for name in ("parser_class", "class_property"):
        if name in basis:
            return "/basis/" + name
    proof = basis["http_path"]
    return f"/basis/evidence/{proof['target_evidence']}"


def _assignments(rows):
    assignments = {}
    for row in rows:
        request = row.get("request") or row["inspected_scope"]["input_check"]["request"]
        condition = request["condition"]
        params = condition["parameters"]
        operation = params["subject"] if condition["kind"] == "operation" else params["at"]
        desired = {operation: "shared_http_call"}
        if condition["kind"] != "operation":
            desired[params["subject"]] = "shared_http_argument"
        if any(name in assignments and assignments[name] != value for name, value in desired.items()):
            return None
        assignments.update(desired)
    return assignments


def check_http_joint(scenario, rows, session, state, candidates, id_prefix):
    """Create explicit alternative candidates without coalescing independent observations."""
    capabilities = getattr(session, "joint_capabilities", ())
    if not isinstance(capabilities, (tuple, list, set, frozenset)) or "http_argument_joint" not in capabilities:
        return
    if scenario.get("constraints"):
        state.setdefault("joint_diagnostic", {"code": "unsupported", "reason":
            "The HTTP slice does not discharge additional profile identity/event constraints"})
        return
    by_id = {row["condition_id"]: row for row in rows}
    # Package membership holds for every invocation in this exact build.
    # It has a graph receipt, never a runtime case or a path identity.
    build_members = set()
    for row in rows:
        scope = row.get("inspected_scope", {})
        if (row.get("selected_handler") == "go.build.packages"
                and row["basis"].get("code") == "build_package_present"
                and scope.get("complete") is True and scope.get("matched_packages")
                and scope.get("project_ref") == session.project_ref
                and scope.get("snapshot_id") == row.get("snapshot_id") == session.snapshot_id):
            build_members.add(row["condition_id"])
    alternatives = positive_alternatives(scenario["logic"], rows, build_members)
    checks = state.setdefault("joint_checks", [])
    for alternative in alternatives:
        selected = [by_id[name] for name in alternative if name not in build_members]
        assignments = _assignments(selected)
        if assignments is None:
            continue
        refs = [row["basis"]["http_case"]["case_ref"] for row in selected]
        # Existing same_path contracts require at least two selected cases.
        # A single class property is not promoted into a joint scenario proof.
        if len(refs) < 2:
            continue
        request = joint_request(request_id=f"{id_prefix}/http-joint-{len(checks)}",
            snapshot_id=session.snapshot_id, project_ref=session.project_ref, cases=refs,
            bindings=assignments, constraints=[{"kind": "same_path", "cases": refs}])
        facts = {name: {"value": "TRUE", "request_id": by_id[name]["request_id"],
                        "evidence_pointer": "/inspected_scope"} for name in alternative if name in build_members}
        for row, ref in zip(selected, refs, strict=True):
            pointer = _proof_pointer(row)
            row["cases"] = [{"case_ref": ref, "evidence_pointer": pointer}]
            facts[row["condition_id"]] = {"value": row["value"], "request_id": row["request_id"],
                "case_ref": ref, "evidence_pointer": pointer}
        candidate = {"candidate_id": f"{id_prefix}/http-variant-{len(checks)}",
            "snapshot_id": session.snapshot_id, "case_refs": refs, "facts": facts,
            "selected_alternative": list(alternative), "joint_request_id": request["request_id"],
            "joint_feasibility": "UNKNOWN", "joint_reason": "The selected HTTP cases await a correlated joint proof"}
        candidates.append(candidate)
        check = {"candidate_id": candidate["candidate_id"], "request": request, "response": None}
        checks.append(check)
        try:
            response = session.check_request(request)
        except GoCheckError as exc:
            check.update(completion="completed", response=exc.response)
            raise
        except (ValueError, OSError) as exc:
            check.update(completion="interrupted", diagnostic={"code": "check_interrupted", "reason": str(exc)})
            raise
        check.update(completion="completed", response=response)
        candidate["joint_feasibility"] = response["status"]
        candidate["joint_reason"] = response["basis"]["reason"]

