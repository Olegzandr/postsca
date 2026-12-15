"""Explain the review priority of an unresolved finding using the finished analysis."""
from .domain_predicates import UNDISPATCHED_KINDS
from .engine import FALSE, TRUE, UNKNOWN, evaluate_logic
from .exclusion_coverage import logic_for_build


def _live_leaves(node, facts, pointer, desired=TRUE, choices=()):
    """Yield only predicates that could support this polarity in this frame."""
    value = evaluate_logic(node, facts)
    opposite = FALSE if desired == TRUE else TRUE
    if value == opposite:
        return
    if "condition" in node:
        yield node["condition"], desired, pointer, choices
    elif "not" in node:
        yield from _live_leaves(node["not"], facts, pointer + "/not", opposite, choices)
    else:
        op = "all" if "all" in node else "any"
        if "exclusion_coverage" in node and value == UNKNOWN:
            yield None, desired, pointer, choices
        for i, child in enumerate(node[op]):
            if value == UNKNOWN or evaluate_logic(child, facts) == desired:
                alternatives = op == "any" if desired == TRUE else op == "all"
                selected = choices + ((pointer, i),) if alternatives else choices
                yield from _live_leaves(child, facts, f"{pointer}/{op}/{i}", desired, selected)


def _question(condition, scenario):
    if condition.get("manual_question"):
        return condition["manual_question"]
    parameters = condition["parameters"]
    if condition["kind"] == "source_stated":
        return f"Выполняется ли в выбранной сборке условие «{parameters['statement']}»?"
    if condition["kind"] == "operation":
        binding = next(b for b in scenario["bindings"] if b["id"] == parameters["subject"])
        selector = binding["selector"]
        label = ", ".join(selector.get("names", [])) or binding.get("description", binding["id"])
        action = {"executed": "Выполняется ли", "reachable": "Достижим ли", "present": "Присутствует ли"}
        return f"{action[parameters['state']]} вызов {label} в выбранной сборке?"
    if parameters.get("feature") == "go.build.packages":
        packages = ", ".join(parameters["expected"]["literal"])
        return f"Содержит ли выбранная сборка хотя бы один из пакетов {packages}?"
    description = condition.get("description") or condition["support"].get("rationale") or condition["id"]
    return f"Подтверждается ли для этого варианта условие «{description}»?"


def _frames(result, path):
    build = result.get("invariant_evaluation", {}).get("facts", {})
    yield path, build
    for group in ("candidates", "observed_candidates"):
        for ix, candidate in enumerate(result.get(group, [])):
            if candidate.get("verdict") == "EXCLUDED" or candidate.get("applicability") == FALSE:
                continue
            local = {key: fact for key, fact in candidate.get("facts", {}).items()
                     if isinstance(fact, dict) and fact.get("candidate_id", candidate.get("candidate_id")) == candidate.get("candidate_id")}
            if any(fact.get("value") in (TRUE, FALSE) and build.get(key, {}).get("value") in (TRUE, FALSE)
                   and build[key]["value"] != fact["value"] for key, fact in local.items()):
                continue
            values = {**build, **{key: fact for key, fact in local.items()
                                 if fact.get("value") in (TRUE, FALSE) or key not in build}}
            yield f"{path}/{group}/{ix}", values


def _review_scenario(result, definition, path):
    conditions = {c["id"]: (i, c) for i, c in enumerate(definition["conditions"])}
    bases = {r["request_id"]: r["basis"] for r in result.get("condition_results", [])}
    confirmed, open_questions, supported_questions = {}, {}, {}
    pointer = result["profile_pointer"] + "/logic"
    receipts = result.get("exclusion_coverage", [])
    logic = logic_for_build(definition["logic"], pointer, receipts)
    unverified = {r["logic_pointer"]: (i, r) for i, r in enumerate(receipts) if r["status"] != "complete"}
    coverage_questions = {}
    for frame, facts in _frames(result, path):
        supported_choices = []
        pending = {}
        for ident, desired, branch, choices in _live_leaves(logic, facts, pointer):
            if ident is None:
                if frame == path and branch in unverified:
                    i, receipt = unverified[branch]
                    coverage_questions[branch] = {"scenario_id": definition["id"], "logic_pointer": branch,
                        "question": "Охватывают ли перечисленные точки входа и проверенные состояния все варианты этой ветви в выбранной сборке?",
                        "reason": receipt["reason"], "proof_ref": f"{path}/exclusion_coverage/{i}"}
                continue
            i, condition = conditions[ident]
            item = {"scenario_id": definition["id"], "condition_id": ident,
                    "profile_pointer": f"{result['profile_pointer']}/conditions/{i}",
                    "logic_pointer": branch, "scope_ref": frame, "required_value": desired,
                    "source_refs": condition["support"].get("evidence", [])}
            fact = facts.get(ident, {})
            value = fact.get("value", UNKNOWN)
            if value == UNKNOWN:
                pending[branch, frame] = (choices, {**item, "question": _question(condition, definition)})
            elif (value == desired and condition["support"]["basis"] != "hypothesis"
                  and (condition["kind"] not in UNDISPATCHED_KINDS or fact.get("relation") == "same_domain_frame")):
                proof = fact.get("proof_ref")
                if not proof and fact.get("evidence") and frame != path:
                    proof = f"{frame}/facts/{ident}/evidence"
                if proof:
                    # A condition may have distinct observations at several calls.
                    basis = bases.get(fact.get("request_id"), {})
                    build_fact = result.get("invariant_evaluation", {}).get("facts", {}).get(ident, {})
                    if build_fact.get("proof_ref") == proof:
                        item["scope_ref"] = path + "/invariant_evaluation"
                    supports_priority = condition["parameters"].get("feature") != "go.build.packages"
                    confirmed[branch, proof] = {**item, "value": value, "proof_ref": proof,
                                               "supports_priority": supports_priority,
                                               "reason": fact.get("reason") or basis.get("reason") or condition["id"]}
                    if supports_priority:
                        supported_choices.append(dict(choices))
        if frame == path:
            open_questions.update({k: question for k, (_, question) in pending.items()})
        for key, (choices, question) in pending.items():
            if any(all(seen.get(node, slot) == slot for node, slot in choices) for seen in supported_choices):
                supported_questions[key] = question
    has_priority_evidence = any(f["supports_priority"] for f in confirmed.values())
    questions = supported_questions if has_priority_evidence else open_questions
    candidates = [*result.get("candidates", []), *result.get("observed_candidates", [])]
    if not confirmed and candidates and all(c.get("verdict") == "EXCLUDED" for c in candidates):
        questions = {"coverage": {"scenario_id": definition["id"],
                     "question": f"Есть ли в выбранной сборке другие вызовы или состояния для сценария «{definition['title']}»?",
                     "reason": result["reason"], "proof_ref": path}}
    questions.update(coverage_questions)
    if definition.get("manual_question"):
        questions["scenario"] = {"scenario_id": definition["id"], "question": definition["manual_question"],
                                 "profile_pointer": result["profile_pointer"] + "/manual_question",
                                 "source_refs": definition["support"]["evidence"], "proof_ref": path,
                                 "reason": result["reason"]}
    if not questions:
        review = result.get("positive_sufficiency", {})
        effect = definition.get("effect_detail", {}).get("statement", definition["effect"])
        if result.get("reason_code") == "positive_sufficiency_unverified" or review.get("status") == "unverified":
            detail = {"question": f"Достаточны ли подтверждённые условия для эффекта {effect} при доступе, описанном в сценарии?",
                      "reason": review.get("reason") or result["reason"],
                      "proof_ref": path + "/positive_sufficiency" if review else path}
        else:
            detail = {"question": f"Выполняются ли условия для эффекта {effect} совместно для одного применимого варианта?",
                      "reason": result["reason"], "proof_ref": path}
        questions["remaining"] = {"scenario_id": definition["id"], **detail}
    return list(confirmed.values()), list(questions.values())


def review_priority(row, profile, index):
    decision = row["cve_result"]
    if decision["verdict"] != UNKNOWN:
        return {"priority": "not_required", "confirmed": [], "questions": []}
    confirmed, questions = [], []
    base = f"/analysis/findings/{index}"
    definitions = {s["id"]: s for s in (profile or {}).get("scenarios", [])}
    for i, result in enumerate(row["scenarios"]):
        definition = definitions.get(result.get("scenario_id"))
        if (not definition or result.get("verdict") != UNKNOWN or not result.get("profile_pointer")
                or result.get("reason_code") == "conflicting_evidence"
                or result.get("fact_ledger", {}).get("target_build", {}).get("valid") is False):
            continue
        evidence, pending = _review_scenario(result, definition, f"{base}/scenarios/{i}")
        if definition.get("support", {}).get("basis") != "hypothesis":
            confirmed.extend(evidence)
        questions.extend(pending)
    technical = decision.get("technical_diagnostic")
    if technical or decision.get("reason_code") in {"technical_error", "build_integrity_failed"}:
        questions.append({"question": "Как устранить указанную ошибку и проверить выбранную сборку полностью?",
                          "reason": technical or decision["reason"], "proof_ref": base + "/cve_result"})
    if row["applicability"].get("value") == UNKNOWN and row["profile"].get("status") == "selected":
        questions.append({"question": "Какая версия компонента фактически выбрана и затронута ли она по источнику?",
                          "reason": row["applicability"].get("reason"), "proof_ref": base + "/applicability"})
    if not questions:
        prompt = ("Какая активная редакция описывает эту уязвимость для выбранного компонента?"
                  if row["profile"].get("status") != "selected" else
                  "Какой результат проверки недостаёт для вывода по выбранной сборке?")
        questions.append({"question": prompt, "reason": decision["reason"], "proof_ref": base + "/cve_result"})
    priority = "elevated" if any(f["supports_priority"] for f in confirmed) else "normal"
    return {"priority": priority, "confirmed": confirmed, "questions": questions}
