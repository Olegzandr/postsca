"""Select witnesses of the profile's identity constraint in the open Go snapshot."""
from itertools import product

from .go_runner import GoCheckError
from .profile_bindings import go_symbol_form
from .wire_protocol import joint_request


def _required_pair(scenario, results):
    """The first executor proves a conjunction of two direct method-presence facts."""
    operands = scenario["logic"].get("all", [])
    if len(operands) != 2 or any(set(item) != {"condition"} for item in operands):
        return None
    ids = [item["condition"] for item in operands]
    if ids[0] == ids[1] or len(scenario["component_refs"]) != 1:
        return None
    bindings = {b["id"]: b for b in scenario["bindings"]}
    definitions = {c["id"]: c for c in scenario["conditions"]}
    by_id = {r["condition_id"]: r for r in results}
    operations = []
    for identifier in ids:
        condition = definitions[identifier]
        params = condition["parameters"]
        if condition["kind"] != "operation" or params["state"] != "present":
            return None
        op = bindings[params["subject"]]
        sel = op["selector"]
        if (op["kind"] != "operation" or sel["kind"] != "symbol" or len(sel["names"]) != 1
                or go_symbol_form(sel["names"][0]) != "method"):
            return None
        operations.append(op["id"])
    constraints = scenario.get("constraints", [])
    if not constraints and operations[0] == operations[1]:
        return [by_id[i] for i in ids], operations, []
    if len(constraints) != 1 or constraints[0]["kind"] != "same_instance" or operations[0] == operations[1]:
        return None
    receivers = constraints[0]["bindings"]
    if len(receivers) != 2:
        return None
    receiver_ops = {bindings[r]["selector"].get("of") for r in receivers
                    if bindings[r]["kind"] == "object" and bindings[r]["selector"]["kind"] == "receiver"}
    if receiver_ops == set(operations):
        return [by_id[i] for i in ids], operations, receivers
    return None


def _cases(row):
    """Case indices are the original Go evidence indices, before any filtering."""
    cases = []
    if row["value"] == "TRUE" and row["basis"]["code"] == "typed_call_present":
        for index, site in enumerate(row["basis"]["evidence"]):
            if "sha256" in site:
                ref = f"{row['snapshot_id']}/{row['request_id']}/call/{index}"
                cases.append(({"case_ref": ref, "evidence_pointer": f"/basis/evidence/{index}"}, site))
    row["cases"] = [case for case, _ in cases]
    return cases


def _site_key(site):
    return site["file"], site["sha256"], site["line"], site["column"]


def _pairs(left, right, receiver_constraint):
    if receiver_constraint:
        # Two calls of different methods can be made on one object.
        yield from product(left, right)
    else:
        # A repeated operation binding must denote the very same call.
        by_site = {}
        for entry in right:
            by_site.setdefault(_site_key(entry[1]), []).append(entry)
        for entry in left:
            for other in by_site.get(_site_key(entry[1]), []):
                yield entry, other


def check_joint_pairs(scenario, rows, session, state, candidates, id_prefix):
    """Replace single-call candidates by the pairs selected by this profile."""
    plan = _required_pair(scenario, rows)
    if plan is None:
        if scenario.get("constraints"):
            state["joint_diagnostic"] = {"code": "unsupported",
                "reason": "No joint handler for this logic, set of conditions and identity constraints"}
        return
    if "local_receiver_pair" not in getattr(session, "joint_capabilities", ()):
        state["joint_diagnostic"] = {"code": "unsupported",
            "reason": "This Go session does not advertise the local method-pair joint check"}
        return
    rows, operations, receivers = plan
    left, right = (_cases(row) for row in rows)
    checks = state["joint_checks"] = []
    for index, pair in enumerate(_pairs(left, right, receivers)):
        if index == 0:
            candidates.clear()
        refs = [case["case_ref"] for case, _ in pair]
        constraints = [{"kind": "same_path", "cases": refs}]
        if receivers:
            # These equal labels express the required equality. Go resolves
            # the actual receiver of each case independently from the snapshot.
            assignments = dict.fromkeys(receivers, "shared_receiver")
            constraints.append({"kind": "same_instance", "bindings": receivers})
        else:
            assignments = {operations[0]: operations[0]}
        request = joint_request(request_id=f"{id_prefix}/joint-{index}", snapshot_id=session.snapshot_id,
            project_ref=session.project_ref, cases=refs, bindings=assignments, constraints=constraints)
        facts = {row["condition_id"]: {"value": "TRUE", "request_id": row["request_id"], **case}
                 for row, (case, _) in zip(rows, pair, strict=True)}
        candidate = {"candidate_id": f"{id_prefix}/pair-{index}", "snapshot_id": session.snapshot_id,
                     "case_refs": refs, "facts": facts, "joint_request_id": request["request_id"],
                     "joint_feasibility": "UNKNOWN"}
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
    if not checks:
        state["joint_diagnostic"] = {"code": "joint_cases_unavailable",
            "reason": "No confirmed pair of cases matches the profile's shared binding"}
