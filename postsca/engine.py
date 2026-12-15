"""Conservative three-valued verdicts for already scoped analysis facts.

The caller supplies a validated profile and an exact target component. Each
candidate is ONE agreed call/argument/execution variant, including a chosen
alternative when necessary. Facts from different candidates are never joined.
Search and state completeness and build-wide condition facts must come from
verified evidence. CVE verdicts cover the active profile for the selected
component and configuration.
"""

from collections import Counter
from collections.abc import Mapping
from copy import deepcopy
from .domain_predicates import UNDISPATCHED_KINDS
from .domain_static import DOMAIN_ABSENCE_HANDLER
from .module_scope import HANDLER as MODULE_ABSENCE_HANDLER
from .ssh_server import ABSENCE_CODES
from .exclusion_coverage import guarded_groups, logic_for_build
from .scenario_review_policy import MANUAL_OBSERVATION_SCHEMA


TRUE = "TRUE"
FALSE = "FALSE"
UNKNOWN = "UNKNOWN"
EXPLOITATION_POSSIBLE = "EXPLOITATION_POSSIBLE"
EXCLUDED = "EXCLUDED"


def _truth(value):
    if isinstance(value, Mapping):
        value = value.get("value")
    return value if isinstance(value, str) and value in (TRUE, FALSE, UNKNOWN) else UNKNOWN


def evaluate_logic(expression, facts):
    """Evaluate condition/all/any/not with strong Kleene truth tables.

    Missing and unsupported facts remain UNKNOWN, including under not. Facts
    may be truth strings or objects containing a ``value`` truth string. Their
    diagnostics and evidence remain separate from logical evaluation. Malformed
    expressions, empty operators and non-truth values cannot prove a result.
    """
    if not isinstance(facts, Mapping):
        facts = {}

    def evaluate(node):
        if not isinstance(node, Mapping):
            return UNKNOWN
        guarded = node.keys() == {"any", "exclusion_coverage"}
        if len(node) != 1 and not guarded:
            return UNKNOWN
        if "condition" in node:
            identifier = node["condition"]
            return _truth(facts.get(identifier)) if isinstance(identifier, str) else UNKNOWN
        if "not" in node:
            value = evaluate(node["not"])
            return {TRUE: FALSE, FALSE: TRUE, UNKNOWN: UNKNOWN}[value]
        operator = "all" if "all" in node else "any" if "any" in node else None
        operands = node.get(operator) if operator is not None else None
        if not isinstance(operands, list) or not operands:
            return UNKNOWN
        values = [evaluate(operand) for operand in operands]
        if operator == "all":
            return FALSE if FALSE in values else UNKNOWN if UNKNOWN in values else TRUE
        return TRUE if TRUE in values else UNKNOWN if UNKNOWN in values or guarded else FALSE

    try:
        return evaluate(expression)
    except RecursionError:
        return UNKNOWN


def _decision(verdict, code, reason):
    return {"verdict": verdict, "reason_code": code, "reason": reason}


def scenario_sufficiency(selection, scenario_id):
    """Read the scenario-specific review from the selected revision's admission receipt."""
    if "positive_sufficiency" not in selection and selection.get("schema_version") != MANUAL_OBSERVATION_SCHEMA:
        return None
    reviews = selection.get("positive_sufficiency")
    review = reviews.get(scenario_id) if isinstance(reviews, Mapping) else None
    if isinstance(review, Mapping) and review.get("status") in ("passed", "unverified"):
        return review
    return {"status": "unverified", "reason": "В решении допуска нет подтверждения достаточности для этого сценария.",
            "evidence": []}


def _withhold_positive(scenario, code, reason, missing):
    decision = _decision(UNKNOWN, code, reason)
    for key in ("candidates", "observed_candidates"):
        for candidate in scenario.get(key, []):
            if candidate.get("verdict") == EXPLOITATION_POSSIBLE:
                candidate.update(decision, unresolved={missing: reason})
    scenario.pop("witnesses", None)
    if scenario.get("verdict") == EXPLOITATION_POSSIBLE:
        scenario.update(decision)


def _apply_positive_limits(scenario):
    if "positive_sufficiency" not in scenario and "effect_detail" not in scenario:
        return
    review = scenario.get("positive_sufficiency")
    if isinstance(review, Mapping) and review.get("status") == "passed":
        return
    reason = "Рецензия не подтверждает, что выполнения условий достаточно для заявленного эффекта."
    if isinstance(review, Mapping) and review.get("reason"):
        reason += " " + review["reason"]
    _withhold_positive(scenario, "positive_sufficiency_unverified", reason, "positive_sufficiency")


def _relevant_leaves(expression, facts, value):
    """Identify the leaves supporting this value, following the polarity of not."""
    if not isinstance(expression, Mapping) or evaluate_logic(expression, facts) != value:
        return []
    if isinstance(expression.get("condition"), str):
        return [expression["condition"]]
    if "not" in expression:
        opposite = {TRUE: FALSE, FALSE: TRUE, UNKNOWN: UNKNOWN}[value]
        return _relevant_leaves(expression["not"], facts, opposite)
    children = expression.get("all", expression.get("any"))
    if not isinstance(children, list):
        return []
    return list(dict.fromkeys(leaf for child in children for leaf in _relevant_leaves(child, facts, value)))


def _mask_unobserved(facts, unobserved):
    """Source citations establish a profile requirement, never its project value."""
    for identifier in unobserved.intersection(facts):
        fact = facts[identifier]
        facts[identifier] = {**fact, "value": UNKNOWN} if isinstance(fact, Mapping) else UNKNOWN


def _package_presence_only():
    return _decision(UNKNOWN, "package_presence_only",
                     "Установлен состав пакетов сборки. Для положительного вывода требуется подтверждение поведения программы.")


def _evaluate_candidate(expression, candidate, applicability, unobserved, package_scope):
    result = deepcopy(dict(candidate)) if isinstance(candidate, Mapping) else {}
    result.pop("decisive_conditions", None)
    result.pop("unresolved", None)
    facts = result.get("facts", {})
    if isinstance(facts, Mapping):
        _mask_unobserved(facts, unobserved)
        # Optional scope assertions from an adapter must agree with the frame.
        scoped = {}
        for identifier, fact in facts.items():
            if (isinstance(fact, Mapping) and "candidate_id" in fact
                    and fact["candidate_id"] != result.get("candidate_id")):
                scoped[identifier] = UNKNOWN
            else:
                scoped[identifier] = fact
        facts = scoped
    logic = evaluate_logic(expression, facts)
    candidate_applicability = (FALSE if applicability == FALSE else
                               _truth(result.get("applicability", applicability)))
    joint = _truth(result.get("joint_feasibility"))
    result.update(logic=logic, applicability=candidate_applicability, joint_feasibility=joint)
    if logic == FALSE:
        result["decisive_conditions"] = _relevant_leaves(expression, facts, FALSE)
    if candidate_applicability == FALSE:
        decision = _decision(EXCLUDED, "not_applicable", "Доказана неприменимость к этому варианту.")
    elif logic == FALSE:
        decision = _decision(EXCLUDED, "logic_false", "Логика сценария ложна для этого варианта.")
    elif joint == FALSE:
        decision = _decision(EXCLUDED, "joint_infeasible", "Доказана невозможность совместного выполнения.")
    elif logic == TRUE and candidate_applicability == TRUE and joint == TRUE:
        if package_scope and package_scope.issuperset(_relevant_leaves(expression, facts, TRUE)):
            decision = _package_presence_only()
            result["unresolved"] = {"package_presence_only": decision["reason"]}
        else:
            decision = _decision(EXPLOITATION_POSSIBLE, "confirmed_candidate",
                                 "Подтверждены применимость, логика и совместная выполнимость одного варианта.")
    else:
        decision = _decision(UNKNOWN, "unresolved_candidate",
                             "Не установлены все необходимые основания для этого варианта.")
        missing = {}
        if logic == UNKNOWN:
            missing["conditions"] = _relevant_leaves(expression, facts, UNKNOWN)
        if joint == UNKNOWN:
            missing["joint"] = result.get("joint_reason", "No correlated joint proof for this candidate")
        if candidate_applicability == UNKNOWN:
            missing["applicability"] = "Version applicability for this candidate is unconfirmed"
        result["unresolved"] = missing
    result.update(decision)
    return result


def evaluate_scenario(scenario, candidates, *, applicability=UNKNOWN,
                      search_complete=False, states_complete=False, scenario_pointer="", observed_candidates=(),
                      invariant_facts=None, positive_sufficiency=None, exclusion_coverage=(), executable_disproof=None,
                      joint_observations=()):
    """Evaluate a scenario without merging independent candidate fact maps.

    An invariant fact must cover every relevant execution of this condition in
    the selected target. Its producer validates the evidence and snapshot. These
    facts may disprove the scenario expression independently of a joint proof.
    Local facts remain in their own candidates.
    ``joint_feasibility`` uses TRUE/FALSE/UNKNOWN independently of ``logic``.
    """
    applicability = _truth(applicability)
    scenario = scenario if isinstance(scenario, Mapping) else {}
    logic = logic_for_build(scenario.get("logic"), scenario_pointer + "/logic", exclusion_coverage)
    unobserved = {condition["id"] for condition in scenario.get("conditions", [])
                     if condition.get("kind") in UNDISPATCHED_KINDS}
    package_scope = {c["id"] for c in scenario.get("conditions", [])
                     if c.get("kind") == "environment" and c.get("parameters", {}).get("feature") == "go.build.packages"}
    # A domain-property projection can have a validated observation on the
    # very same call. Unlock only the leaf cited by that joint receipt.
    domain_ids = {c["id"] for c in scenario.get("conditions", []) if c.get("kind") == "domain_property"}
    joint_facts = {o["request_id"]: set(o["fact_ids"]) for o in joint_observations
                   if o["value"] == TRUE and o.get("fact_ids")}
    evaluated = []
    for candidate in candidates:
        verified = set()
        if joint_facts and isinstance(candidate, Mapping) and candidate.get("joint_feasibility") == TRUE:
            ids = joint_facts.get(candidate.get("joint_request_id"), set())
            verified = {k for k, f in candidate.get("facts", {}).items()
                        if k in domain_ids and isinstance(f, Mapping) and f.get("fact_id") in ids}
        evaluated.append(_evaluate_candidate(logic, candidate, applicability, unobserved - verified, package_scope))
    result = {"scenario_id": scenario.get("id"), "applicability": applicability,
              "search_complete": search_complete is True,
              "states_complete": states_complete is True, "candidates": evaluated}
    # These frames have observation-local logic. An independent joint proof is
    # still required to elevate an observation into a positive scenario witness.
    if exclusion_coverage:
        result["exclusion_coverage"] = list(exclusion_coverage)
    observed = []
    for candidate in observed_candidates:
        scoped = set()
        if candidate.get("scope_kind") == "domain_object_instance":
            scoped = {key for key, fact in candidate.get("facts", {}).items()
                      if isinstance(fact, Mapping) and fact.get("relation") == "same_domain_frame"}
        observed.append(_evaluate_candidate(logic, {**candidate, "joint_feasibility": UNKNOWN},
                                            applicability, unobserved - scoped, package_scope))
    if observed:
        result["observed_candidates"] = observed
    invariant_logic = UNKNOWN
    if isinstance(invariant_facts, Mapping) and invariant_facts:
        facts = {key: deepcopy(fact) for key, fact in invariant_facts.items()
                 if isinstance(key, str) and isinstance(fact, Mapping)
                 and isinstance(fact.get("proof_ref"), str) and fact["proof_ref"].strip()}
        proved_absent = set()
        for condition in scenario.get("conditions", []):
            ident, kind = condition["id"], condition.get("kind")
            fact = facts.get(ident, {})
            if fact.get("value") != FALSE:
                continue
            if ((kind == "domain_property" and fact.get("handler") in {*ABSENCE_CODES, DOMAIN_ABSENCE_HANDLER})
                    or (kind in {"domain_property", "manual_observation"} and fact.get("handler") == MODULE_ABSENCE_HANDLER)):
                proved_absent.add(ident)
        _mask_unobserved(facts, unobserved - proved_absent)
        invariant_logic = evaluate_logic(logic, facts)
        result["invariant_evaluation"] = {
            "logic": invariant_logic, "facts": facts,
            "decisive_conditions": _relevant_leaves(logic, facts, FALSE) if invariant_logic == FALSE else [],
            "missing_conditions": _relevant_leaves(logic, facts, UNKNOWN),
        }
    witnesses = [index for index, item in enumerate(evaluated) if item["verdict"] == EXPLOITATION_POSSIBLE]
    execution_false = bool(executable_disproof and executable_disproof.get("cases") and all(
        evaluate_logic(logic_for_build(logic, "/logic", executable_disproof.get("runtime_coverage", [])),
                       {i: FALSE for i in case["false_conditions"]}) == FALSE
        for case in executable_disproof["cases"]))
    if execution_false:
        result["executable_disproof"] = executable_disproof
    package_evidence = any(item["reason_code"] == "package_presence_only" for item in evaluated)
    hypothetical = scenario.get("support", {}).get("basis") == "hypothesis"
    if hypothetical:
        reason = "Связь условий сценария с заявленным эффектом имеет гипотетическое основание в профиле."
        result["diagnostics"] = [{"code": "scenario_hypothesis", "pointer": scenario_pointer + "/support/basis",
                                  "message": reason}]
    if applicability == FALSE:
        decision = _decision(EXCLUDED, "scenario_not_applicable", "Доказана неприменимость всего сценария.")
    elif ((witnesses or package_evidence) and invariant_logic == FALSE) or (witnesses and execution_false):
        decision = _decision(UNKNOWN, "conflicting_evidence",
                             "Доказательства общего условия и совместно выполнимого варианта противоречат друг другу.")
    elif invariant_logic == FALSE:
        decisive = ", ".join(f"{identifier}={facts[identifier]['value']}"
                             for identifier in result["invariant_evaluation"]["decisive_conditions"])
        decision = _decision(EXCLUDED, "invariant_logic_false",
                             f"Для всех вариантов выбранной сборки установлено {decisive}. Формула сценария ложна.")
    elif execution_false:
        decision = _decision(EXCLUDED, executable_disproof["code"],
                             "Формула ложна во всех рассмотренных вариантах выбранного исполняемого файла.")
    elif witnesses and hypothetical:
        decision = _decision(UNKNOWN, "scenario_hypothesis", reason)
        for index in witnesses:
            evaluated[index].update(decision)
    elif witnesses:
        decision = _decision(EXPLOITATION_POSSIBLE, "confirmed_candidate",
                             "Подтверждён хотя бы один применимый вариант сценария.")
        result["witnesses"] = witnesses
    elif evaluated and search_complete is True and states_complete is True and not any(
            guarded_groups(logic, scenario_pointer + "/logic")) and all(
            item["verdict"] == EXCLUDED for item in [*evaluated, *observed]):
        decision = _decision(EXCLUDED, "complete_exclusion",
                             "Полный поиск и охват состояний подтверждают исключение всех вариантов.")
    elif package_scope and (package_evidence
            or invariant_logic == TRUE and package_scope.issuperset(_relevant_leaves(logic, facts, TRUE))):
        decision = _package_presence_only()
    else:
        gaps = []
        for item in [*evaluated, *observed]:
            if item["logic"] == FALSE and (search_complete is not True or states_complete is not True):
                gaps.append({"candidate_id": item.get("candidate_id"), "conditions": item["decisive_conditions"],
                             "missing": "Доказательство, что эти значения охватывают все применимые варианты и состояния."})
            elif item["verdict"] == UNKNOWN:
                gaps.append({"candidate_id": item.get("candidate_id"), **item["unresolved"]})
        result["exclusion_gaps"] = gaps
        decision = _decision(UNKNOWN, "incomplete_exclusion",
                             "Нет подтверждённого варианта или достаточных оснований исключить все варианты.")
    result.update(decision)
    if scenario.get("effect") == "source_described":
        result["effect_detail"] = deepcopy(scenario.get("effect_detail", {}))
    if positive_sufficiency is not None:
        result["positive_sufficiency"] = deepcopy(positive_sufficiency)
    _apply_positive_limits(result)
    return result


def evaluate_cve(scenario_results, *, version_applicability=UNKNOWN, profile_complete=None,
                 expected_scenario_ids=None, open_areas=()):
    """Aggregate the active profile's scenarios for one component/version/configuration.

    Callers either supply the expected IDs or pass the full set of relevant
    scenario results. The historical profile_complete flag is metadata only.
    """
    version_applicability = _truth(version_applicability)
    scenarios = deepcopy(list(scenario_results))
    for scenario in scenarios:
        _apply_positive_limits(scenario)
    result = {"scope": "active_profile", "version_applicability": version_applicability, "scenarios": scenarios}
    if profile_complete is not None:
        result["profile_complete"] = profile_complete is True
    unresolved_areas = [area for area in open_areas if area["relevance"] != FALSE]
    version_gap = any(area["kind"] == "version" for area in unresolved_areas)
    if open_areas:
        result["open_coverage"] = list(open_areas)
    missing, duplicates, unexpected = [], [], []
    if expected_scenario_ids is not None:
        expected = list(expected_scenario_ids)
        observed = Counter(item.get("scenario_id") for item in scenarios)
        missing = [identifier for identifier in expected if identifier not in observed]
        duplicates = [identifier for identifier, count in observed.items() if count > 1]
        unexpected = [identifier for identifier in observed if identifier not in expected]
        result["scenario_coverage"] = {"expected": expected, "missing": missing,
                                       "duplicate_results": duplicates, "unexpected": unexpected}
    if version_applicability == FALSE and not unresolved_areas:
        decision = _decision(EXCLUDED, "version_not_affected", "Доказана незатронутость точного компонента и версии.")
    elif version_applicability == TRUE and any(
            item.get("verdict") == EXPLOITATION_POSSIBLE
            and item.get("scenario_id") not in duplicates and item.get("scenario_id") not in unexpected
            for item in scenarios):
        decision = _decision(EXPLOITATION_POSSIBLE, "confirmed_scenario",
                             "Подтверждён хотя бы один применимый сценарий CVE.")
    elif unresolved_areas:
        code = "open_version_coverage" if version_gap and version_applicability != TRUE else "open_scenario_coverage"
        decision = _decision(UNKNOWN, code, "Открытая область охвата может относиться к выбранной сборке.")
    elif missing or duplicates or unexpected:
        decision = _decision(UNKNOWN, "incomplete_scenario_results",
                             "Набор результатов не совпадает со сценариями активного профиля для компонента.")
    elif not scenarios:
        decision = _decision(UNKNOWN, "no_relevant_scenarios", "Нет подходящих сценариев для вывода по CVE.")
    elif all(item.get("verdict") == EXCLUDED for item in scenarios):
        decision = _decision(EXCLUDED, "active_profile_exclusion",
                             "Исключены все сценарии активного профиля для выбранного компонента и сборки.")
    elif version_applicability == UNKNOWN:
        decision = _decision(UNKNOWN, "unknown_version_applicability", "Версионная применимость не установлена.")
    elif all(item.get("verdict") == EXCLUDED or item.get("reason_code") == "positive_sufficiency_unverified"
             for item in scenarios):
        decision = _decision(UNKNOWN, "positive_sufficiency_unverified",
                             "Для оставшихся сценариев рецензия не подтверждает достаточность условий.")
    else:
        decision = _decision(UNKNOWN, "unresolved_scenarios", "Остались сценарии без достаточного положительного или отрицательного основания.")
    result.update(decision)
    return result
