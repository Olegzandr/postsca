"""Join SCA/profile snapshots with Go facts; verdict rules live in engine.py."""

from contextlib import nullcontext
import hashlib
import json
from pathlib import Path

from .engine import evaluate_cve, evaluate_scenario, scenario_sufficiency
from .coverage_scope import check_open_areas
from .manual_review import review_priority
from .module_scope import absent_library
from .linked_methods import profile_operations
from .rejected_profile import is_rejected_profile
from .control_experiment import load_experiment
from .external_inputs import ObservationFileError, observation_diagnostic
from .go_runner import GoError, GoRunner
from .operation_trace import load_trace
from .target_context import ContextInputError, load_source_review, load_target_context, match_source_review
from .planner import check_legacy_invariants, check_scenario, uses_snapshot_planner
from .registry_projection import project_legacy_profile
from .versions import affected_version, normalize_goversion


def unknown(reason):
    return {"value": "UNKNOWN", "reason": reason, "evidence": []}


def scenario_plan(scenario, component):
    operations = [b for b in scenario["bindings"] if b["kind"] == "operation" and
                  b["selector"]["kind"] == "symbol" and
                  b["selector"].get("component") == component["id"]]
    if len(operations) != 1 or len(operations[0]["selector"].get("names", [])) != 1:
        return None
    operation = operations[0]
    # The legacy scenario collector has no package argument. Never discard an
    # explicit 0.2.0 subpackage and silently check the same name at module root.
    # The independent operation/present registry path supports that selector.
    if operation["selector"].get("package", component["name"]) != component["name"]:
        return None
    arguments = [b for b in scenario["bindings"] if b["kind"] == "value" and
                 b["selector"]["kind"] == "argument" and
                 b["selector"].get("of") == operation["id"]]
    if len(arguments) != 1:
        return None
    plan = {"operation": operation["id"], "argument": arguments[0]["id"],
            "symbol": operation["selector"]["names"][0],
            "argument_index": arguments[0]["selector"]["index"]}
    for condition in scenario["conditions"]:
        params = condition["parameters"]
        if condition["kind"] == "data_property" and params == {
                "subject": plan["argument"], "at": plan["operation"], "feature": "yaml.input",
                "operator": "matches_class", "expected": {"literal": "yaml.scanner_pathological_nesting"},
                "interpretation": "feasible"}:
            plan["class_query"] = {"class": params["expected"]["literal"], "interpretation": params["interpretation"]}
    receivers = [b for b in scenario["bindings"] if b["kind"] == "object" and
                 b["selector"] == {"kind": "receiver", "of": operation["id"]}]
    if len(receivers) == 1:
        plan["receiver"] = receivers[0]["id"]
        plan["configurations"] = []
        for condition in scenario["conditions"]:
            params = condition["parameters"]
            expected = params.get("expected", {})
            if (condition["kind"] == "configuration" and
                    params.get("subject") == plan["receiver"] and params.get("at") == plan["operation"] and
                    params.get("feature") == "bluemonday.policy.allowed_elements" and
                    params.get("operator") == "contains_all" and
                    set(params) == {"subject", "at", "feature", "operator", "expected"} and
                    set(expected) == {"literal"} and isinstance(expected["literal"], list) and
                    all(isinstance(element, str) for element in expected["literal"])):
                plan["configurations"].append({"id": condition["id"], "feature": params["feature"],
                    "operator": params["operator"], "expected": expected["literal"]})
    return plan


def map_conditions(scenario, plan, candidate, *, profile_path="", scenario_pointer=""):
    """Capabilities are selected by the catalog parameters, never CVE/condition IDs."""
    bindings = {b["id"]: b for b in scenario["bindings"]}
    facts = {}
    for ci, condition in enumerate(scenario["conditions"]):
        context_id = candidate.get("bindings", {}).get("context", {}).get("id")
        if condition.get("support", {}).get("basis") == "hypothesis":
            facts[condition["id"]] = {
                **unknown("This condition is only a profile hypothesis; code observations do not establish its role"),
                "candidate_id": candidate.get("id"), "binding_context": context_id,
                "diagnostics": [{"code": "profile_hypothesis", "path": profile_path,
                                 "pointer": f"{scenario_pointer}/conditions/{ci}/support/basis",
                                 "message": "The condition's profile support is hypothetical"}]}
        if not context_id:
            if condition["id"] in facts:
                continue
            facts[condition["id"]] = unknown("No concrete binding context established by the Go collector")
            continue
        params, kind = condition["parameters"], condition["kind"]
        selected = None
        configuration = next((c for c in plan.get("configurations", [])
                              if c["id"] == condition["id"]), None)
        if kind == "operation" and params == {"subject": plan["operation"], "state": "reachable"}:
            selected = "operation"
        elif (kind == "data_control" and params.get("subject") == plan["argument"] and
              params.get("at") == plan["operation"] and params.get("extent") == "choose" and
              set(params) == {"subject", "at", "actor", "extent"}):
            actor = bindings.get(params.get("actor"), {})
            if actor.get("kind") == "principal" and actor.get("selector") == {
                    "kind": "role", "role": "actor.untrusted"}:
                selected = "control"
        elif kind == "data_property" and params == {
                "subject": plan["argument"], "feature": "yaml.input", "operator": "matches_class",
                "expected": {"literal": "yaml.scanner_pathological_nesting"},
                "at": plan["operation"], "interpretation": "feasible"}:
            selected = "shape"
        elif configuration is not None:
            selected = "configuration"
        if selected is None:
            if condition["id"] not in facts:
                facts[condition["id"]] = unknown("Unsupported condition parameters for this Go analyzer")
        else:
            fact = (candidate.get("configuration_facts", {}).get(condition["id"], {})
                    if selected == "configuration" else candidate.get(selected, {}))
            if condition["id"] in facts:
                # Preserve the observation separately: it must never override the
                # UNKNOWN supplied to the verdict engine for a hypothetical role.
                facts[condition["id"]]["analyzer_observation"] = fact
                continue
            facts[condition["id"]] = {**{key: value for key, value in fact.items() if key != "status"},
                                      "value": fact.get("status", "UNKNOWN"),
                                      "reason": fact.get("reason", "No fact supplied"),
                                      "evidence": fact.get("evidence", []),
                                      "candidate_id": candidate["id"],
                                      "handler": {"shape": "values.MatchClass", "configuration": "values.CompareLiteral",
                                                  "operation": "legacy.operation", "control": "legacy.data_control"}[selected],
                                      "binding_context": context_id}
            if selected == "shape":
                facts[condition["id"]]["class_definition"] = {
                    "catalog_version": "0.1.1", "id": "yaml.scanner_pathological_nesting",
                    "pointer": "/classes/yaml.scanner_pathological_nesting"}
            if selected == "configuration":
                facts[condition["id"]]["profile_parameters"] = {
                    "path": profile_path, "pointer": f"{scenario_pointer}/conditions/{ci}/parameters",
                    **configuration}
    return facts


def _compare_build_version(result, version, profile_path, component_pointer):
    evaluation = affected_version(version, result["affected"])
    for diagnostic in evaluation.pop("diagnostics", []):
        diagnostic["path"] = profile_path
        for field in ("pointer", "interval_pointer"):
            if field in diagnostic:
                diagnostic[field] = component_pointer + "/affected" + diagnostic[field]
        result.setdefault("diagnostics", []).append(diagnostic)
    result.update(evaluation)


def _assess_open_areas(profile, component, applicability, context, version):
    if not profile.get("coverage", {}).get("open_areas"):
        return
    if applicability["value"] in ("TRUE", "FALSE"):
        applicability["confirmed_version"] = version
    areas = check_open_areas(profile, component, applicability, context)
    if applicability["value"] == "FALSE" and any(
            area["kind"] == "version" and area["relevance"] != "FALSE" for area in areas):
        applicability.update(raw_value="FALSE", raw_reason=applicability["reason"], value="UNKNOWN",
                             reason_code="open_version_coverage",
                             reason="The published range cannot exclude an open version/configuration area")
    applicability["open_areas"] = areas


def _finding_verdict(row, expected=None):
    return evaluate_cve(row["scenarios"], version_applicability=row["applicability"]["value"],
                        expected_scenario_ids=expected, open_areas=row["applicability"].get("open_areas", ()))


def _record_version_mismatch(result, sca_version, version):
    result["version_mismatch"] = (sca_version != version) if sca_version and version else None
    if result["version_mismatch"]:
        result["diagnostics"] = [{"code": "sca_build_version_mismatch",
                                  "message": "SCA version differs from the version selected by Go; build version is used"}]


def module_applicability(finding, component, runner, collected, *, profile_path="", component_pointer="", snapshot_id=None):
    result = {"sca_version": finding.get("version"),
              "sca_affected_versions": finding.get("affected_versions"),
              "selected_module": None, "version_mismatch": None,
              "affected": component["affected"]}
    if (component["ecosystem"], component["name"]) == ("Go", "stdlib"):
        raw = runner.config.get("GOVERSION")
        version = normalize_goversion(raw)
        result["evidence"] = [{"source": "build.GOVERSION", "raw_version": raw,
                               "normalized_version": version, "snapshot_id": snapshot_id}]
        if raw is None or raw == "":
            code, reason = "missing_goversion", "The selected build has no GOVERSION"
        elif version is None:
            code, reason = "unrecognized_goversion", f"Unrecognized Go toolchain release in build.GOVERSION: {raw!r}"
        elif not snapshot_id or collected.get("run_status") != "OK":
            code, reason = "unconfirmed_snapshot", "No completed Go snapshot confirms build.GOVERSION"
        else:
            sca_version = result["sca_version"]
            _record_version_mismatch(result, normalize_goversion(sca_version) or sca_version, version)
            _compare_build_version(result, version, profile_path, component_pointer)
            return result
        result.update(value="UNKNOWN", reason=reason, diagnostics=[{"code": code, "message": reason}])
        return result
    selected = [m for m in runner.modules if m.get("Path") == component["name"]]
    if len(selected) != 1:
        result.update(unknown("Exact component not uniquely resolved in the selected Go build list"))
        return result
    module = selected[0]
    result["selected_module"] = {key: module[key] for key in
                                 ("Path", "Version", "Indirect", "Main", "Dir", "GoMod",
                                  "Sum", "GoModSum", "Replace") if key in module}
    version = module.get("Version")
    _record_version_mismatch(result, result["sca_version"], version)
    if module.get("Replace"):
        result.update(unknown("Replacement module requires separate provenance/range assessment"))
    elif component["ecosystem"] != "Go":
        result.update(unknown("Only the Go ecosystem is implemented"))
    elif module.get("Main") and not version:
        result.update(unknown("The main Go module has no selected release version to compare with the profile"))
    elif not any(m.get("Path") == component["name"] and m.get("Version") == version
                 and not m.get("Replace") for m in collected.get("modules", [])):
        result.update(unknown("Module selected in go list but not confirmed in the typed package load"))
    elif collected.get("run_status") != "OK":
        result.update(unknown("Go package loading did not complete"))
    else:
        _compare_build_version(result, version, profile_path, component_pointer)
    return result


def _apply_cve_rejection(row, profile):
    reason = "CVE Program подтвердил статус REJECTED для этого идентификатора."
    row["applicability"] = {"value": "FALSE", "reason_code": "cve_rejected", "reason": reason,
                            "evidence": [profile["rejection"]]}
    row["expected_scenario_ids"] = []
    row["cve_result"] = {"scope": "official_cve_record", "version_applicability": "UNKNOWN",
                         "scenarios": [], "verdict": "EXCLUDED", "reason_code": "cve_rejected", "reason": reason}


def _assess_versions(findings, profiles, rows, runner, inventory, snapshot_id, context=None):
    """Bind every selected finding to the loaded build before the first condition query."""
    selected = []
    for index, (finding, profile) in enumerate(zip(findings, profiles, strict=True)):
        row = {"finding_ref": f"/findings/{index}", "source_refs": finding["source_refs"],
               "profile": finding["profile"], "applicability": unknown("No selected profile"),
               "scenarios": []}
        rows.append(row)
        if is_rejected_profile(profile):
            _apply_cve_rejection(row, profile)
        elif profile is not None:
            ci, component = next((ci, c) for ci, c in enumerate(profile["components"]) if
                                 (c["ecosystem"], c["name"]) == (finding["ecosystem"], finding["component_name"]))
            applicability = module_applicability(finding, component, runner, inventory,
                profile_path=finding["profile"]["path"], component_pointer=f"/components/{ci}", snapshot_id=snapshot_id)
            version = (normalize_goversion(runner.config.get("GOVERSION")) if component["name"] == "stdlib"
                       else (applicability.get("selected_module") or {}).get("Version"))
            _assess_open_areas(profile, component, applicability, context, version)
            row["applicability"] = applicability
            row["expected_scenario_ids"] = [s["id"] for s in profile["scenarios"]
                                            if component["id"] in s["component_refs"]]
            selected.append((index, row, profile, component))
        else:
            row["cve_result"] = {"verdict": "UNKNOWN", "reason": finding["profile"]["reason"],
                                 "reason_code": finding["profile"]["status"]}
    return selected


def _check_scenarios(selected, runner, session, *, mode="auto"):
    if getattr(session, "executable_operations_supported", False):
        session.executable_operations = {op for _, row, profile, component in selected
                                        if row["applicability"]["value"] == "TRUE"
                                        for op in profile_operations(profile, component)}
    collected_cache = {}
    for index, row, profile, component in selected:
        applicability = row["applicability"]
        registry = uses_snapshot_planner(profile)
        projection, gaps = (project_legacy_profile(profile) if not registry
                            else (profile, None))
        for si, scenario in enumerate(profile["scenarios"]):
            if component["id"] not in scenario["component_refs"]:
                continue
            if registry or mode == "registry":
                state = {"scenario_id": scenario["id"], "profile_pointer": f"/scenarios/{si}", "candidates": []}
                row["scenarios"].append(state)
                check_scenario(projection, si, index, row["profile"], applicability["value"], session,
                               state=state, result_index=len(row["scenarios"]) - 1, projection_gaps=gaps)
                continue
            plan = scenario_plan(scenario, component)
            collected = {"run_status": "OK", "modules": [], "candidates": [],
                         "diagnostics": [{"code": "unsupported_binding_plan",
                                          "message": "One operation symbol and one argument are required"}]}
            if plan is not None and component["ecosystem"] == "Go":
                configurations = plan.get("configurations", [])
                key = (component["name"], plan["symbol"], plan["argument_index"],
                       json.dumps(configurations, sort_keys=True), json.dumps(plan.get("class_query"), sort_keys=True))
                if key not in collected_cache:
                    collected_cache[key] = runner.collect(*key[:3], configurations=configurations, class_query=plan.get("class_query"))
                collected = collected_cache[key]
            candidates = []
            for candidate in collected.get("candidates", []):
                candidates.append({"candidate_id": candidate["id"],
                                   "facts": map_conditions(scenario, plan, candidate,
                                       profile_path=row["profile"]["path"], scenario_pointer=f"/scenarios/{si}"),
                                   "bindings": candidate["bindings"],
                                   "profile_bindings": {
                                       plan["operation"]: candidate["bindings"].get("call", {}).get("id"),
                                       plan["argument"]: candidate["bindings"].get("argument", {}).get("id"),
                                       **({plan["receiver"]: candidate["bindings"].get("object", {}).get("id")}
                                          if "receiver" in plan else {}),
                                       **{b["id"]: candidate["bindings"].get("actor", {}).get("id")
                                          for b in scenario["bindings"] if b["kind"] == "principal" and
                                          b["selector"] == {"kind": "role", "role": "actor.untrusted"}}},
                                   "joint_feasibility": candidate["joint"]["status"],
                                   "execution_constraints": candidate["joint"],
                                   "applicability": applicability["value"] if
                                       scenario["component_refs"] == [component["id"]] else "UNKNOWN"})
            state = {}
            invariants = {}
            try:
                if applicability["value"] != "FALSE":
                    invariants = check_legacy_invariants(projection, si, index, row["profile"], session,
                                                         state, len(row["scenarios"]), gaps)
            finally:
                # A failed supplemental request does not invalidate completed legacy observations.
                result = evaluate_scenario(scenario, candidates, applicability=applicability["value"],
                                           positive_sufficiency=scenario_sufficiency(row["profile"], scenario["id"]),
                                           scenario_pointer=f"/scenarios/{si}",
                                           search_complete=collected.get("search_complete", False),
                                           states_complete=collected.get("states_complete", False),
                                           invariant_facts=invariants)
                result.update(state)
                result.update({"profile_pointer": f"/scenarios/{si}", "collection_mode": "legacy_collector",
                               "collector_diagnostics": collected.get("diagnostics", []),
                               "loaded_modules": collected.get("modules", [])})
                row["scenarios"].append(result)
        row["cve_result"] = _finding_verdict(row, row["expected_scenario_ids"])
        if row["cve_result"]["verdict"] == "UNKNOWN" and applicability.get("open_areas"):
            presence = absent_library(component["name"], session)
            if presence:
                # The profile's unmodeled areas have a component but no formally
                # reviewed in-process prerequisite. Report composition separately.
                row["executable_component_presence"] = presence


def _build_inputs(project):
    files = []
    for name in ("go.mod", "go.sum"):
        path = Path(project) / name
        try:
            raw = path.read_bytes()
        except FileNotFoundError:
            continue
        files.append({"path": path.as_posix(), "sha256": hashlib.sha256(raw).hexdigest()})
    return files


def _verify_build(runner, project, analysis):
    """These checks still run if a condition exchange failed."""
    problems = []
    try:
        analysis["module_integrity"] = runner.verify_modules()
    except (ValueError, OSError) as exc:
        problems.append("Module verification failed: " + str(exc))
    try:
        before = {f["path"]: f["sha256"] for f in analysis["input_files"]}
        after = {f["path"]: f["sha256"] for f in _build_inputs(project)}
        for path in sorted(before.keys() | after.keys()):
            if before.get(path) != after.get(path):
                problems.append("Build manifest changed during analysis: " + path)
    except OSError as exc:
        problems.append("Could not verify build manifests: " + str(exc))
    return [{"code": "build_integrity_failed", "message": message} for message in problems]


def _withdraw_build_evidence(row, profile, selection, reason):
    """Retain observations of the parsed snapshot but withdraw their use for the target build."""
    row["applicability"].update(unknown(reason))
    row.pop("executable_component_presence", None)
    for area in row["applicability"].get("open_areas", []):
        area.update(relevance="UNKNOWN", reason_code="build_integrity_failed")
    for scenario in row["scenarios"]:
        definition = next(s for s in profile["scenarios"] if s["id"] == scenario["scenario_id"])
        for candidate in [*scenario["candidates"], *scenario.get("observed_candidates", [])]:
            candidate["applicability"] = candidate["joint_feasibility"] = "UNKNOWN"
            for fact in candidate["facts"].values():
                fact.update(snapshot_value=fact["value"], value="UNKNOWN", reason=reason)
        scenario.pop("witnesses", None)
        scenario.pop("invariant_evaluation", None)
        scenario.pop("executable_disproof", None)
        scenario.pop("exclusion_coverage", None)
        scenario.pop("exclusion_gaps", None)
        if "fact_ledger" in scenario:
            scenario["fact_ledger"]["target_build"] = {"valid": False, "reason": reason}
        scenario.update(evaluate_scenario(definition, scenario["candidates"], applicability="UNKNOWN",
                                          positive_sufficiency=scenario_sufficiency(selection, definition["id"]),
                                          observed_candidates=scenario.get("observed_candidates", []),
                                          scenario_pointer=scenario["profile_pointer"]))


def _finish_partial_report(report, profiles, analysis, integrity_errors):
    reason = analysis["technical_result"]["diagnostics"][0]["message"]
    build_reason = "; ".join(error["message"] for error in integrity_errors)
    for i, finding in enumerate(report["findings"]):
        if i == len(analysis["findings"]):
            analysis["findings"].append({"finding_ref": f"/findings/{i}", "source_refs": finding["source_refs"],
                "profile": finding["profile"], "scenarios": [], "applicability": unknown(reason)})
        row = analysis["findings"][i]
        if i < len(profiles) and is_rejected_profile(profiles[i]):
            _apply_cve_rejection(row, profiles[i])
            continue
        if finding["profile"]["status"] != "selected":
            row["cve_result"] = {"verdict": "UNKNOWN", "reason_code": finding["profile"]["status"],
                                 "reason": finding["profile"]["reason"]}
            continue
        version_withdrawn = bool(integrity_errors) and row["applicability"]["value"] in ("TRUE", "FALSE")
        if integrity_errors:
            _withdraw_build_evidence(row, profiles[i], finding["profile"], build_reason)
        elif "cve_result" in row:
            continue  # A later transport error cannot revoke independently completed checks.
        # In a partially visited profile no completeness conclusion is available.
        # Independently established version exclusion remains decisive.
        expected = row.get("expected_scenario_ids")
        if expected is None and i < len(profiles) and profiles[i] is not None:
            expected = [s["id"] for s in profiles[i]["scenarios"]]
        row["cve_result"] = _finding_verdict(row, expected)
        if row["cve_result"]["reason_code"] == "version_not_affected":
            continue  # The verified version is sufficient even if no scenario has started.
        if version_withdrawn:
            row["cve_result"].update(reason_code="build_integrity_failed", reason=build_reason)
        elif not row["scenarios"]:
            # Analysis stopped before collecting a scenario for this finding.
            row["cve_result"].update(reason_code="technical_error", reason=build_reason or reason)
        row["cve_result"]["technical_diagnostic"] = build_reason or reason


def analyze(report, store, *, project, go="go", cache=".postsca-cache",
            goos=None, goarch=None, tags=(), package=".", trace=None, control_experiment=None,
            context=None, source_review=None, configuration_id="default", analysis_mode="auto",
            max_call_instances=128, max_analysis_steps=4096):
    """Enrich a prepared report. A technical failure yields JSON + nonzero CLI exit."""
    analysis = {"schema_version": "0.1.0", "project": Path(project).as_posix(),
                "technical_result": {"status": "COMPLETE", "diagnostics": []},
                "build": None, "analyzer": None, "commands": [], "findings": [], "analysis_mode": analysis_mode,
                "scope": "Each verdict concerns the active profile's scenarios for the reported component in this build"}
    report["analysis"] = analysis
    runner = None
    profiles = []
    diagnostics = analysis["technical_result"]["diagnostics"]
    try:
        if (type(max_call_instances) is not int or not 1 <= max_call_instances <= 128
                or type(max_analysis_steps) is not int or not 1 <= max_analysis_steps <= 4096):
            raise ValueError("Instance limits require max_call_instances=1..128 and max_analysis_steps=1..4096")
        analysis["limits"] = {"max_instances": max_call_instances, "max_steps": max_analysis_steps}
        profiles = [store.selected_document(finding["profile"]) for finding in report["findings"]]
        if (profiles and all(map(is_rejected_profile, profiles))
                and all(item is None for item in (trace, control_experiment, context))):
            _assess_versions(report["findings"], profiles, analysis["findings"], None, None, None)
            for index, (row, profile) in enumerate(zip(analysis["findings"], profiles, strict=True)):
                row["manual_review"] = review_priority(row, profile, index)
            return True
        analysis["input_files"] = _build_inputs(project)
        runner = GoRunner(project, go=go, cache=cache, goos=goos, goarch=goarch,
                          tags=tags, package=package)
        runner.observation_errors = {}
        runner.configuration_id = configuration_id
        runner.search_repository_settings = context is None
        runner.allow_partial_observations = any(item is not None for item in (trace, control_experiment, context))
        for kind, path, loader in (("trace", trace, load_trace),
                                   ("context", context, load_target_context),
                                   ("control_experiment", control_experiment, load_experiment),
                                   ("source_review", source_review, load_source_review)):
            if path is None:
                continue
            try:
                analysis[kind] = loader(path, runner)
            except (OSError, ValueError) as exc:
                failed = exc.path if isinstance(exc, ObservationFileError) else path
                problem = observation_diagnostic(kind, path, failed, exc)
                runner.observation_errors[kind] = problem
                diagnostics.append(problem)
                analysis[kind] = {"path": Path(path).as_posix(), "status": "invalid", "diagnostic": problem}
                if isinstance(exc, ContextInputError):
                    problem.update(sha256=exc.sha256, pointer=exc.pointer)
                    analysis[kind]["sha256"] = exc.sha256
        analysis["build"] = runner.config
        analysis["analyzer"] = runner.build_helper()
        use_session = (any(p is not None and not is_rejected_profile(p) for p in profiles)
                       or any(kind in analysis and kind not in runner.observation_errors
                              for kind in ("trace", "control_experiment", "context", "source_review")))
        with runner.open_session() if use_session else nullcontext() as session:
            if session is not None:
                session.instance_limits = dict(analysis["limits"])
            if session is not None:
                analysis["snapshot_id"] = session.snapshot_id
                if source_review is not None and "source_review" not in runner.observation_errors:
                    match_source_review(analysis["source_review"], session)
                for kind, problem in getattr(session, "observation_errors", {}).items():
                    if kind not in runner.observation_errors:
                        diagnostics.append(problem)
                        analysis[kind].update(status="invalid", diagnostic=problem)
                        if kind == "context":
                            for observation in analysis[kind]["values"]:
                                observation["eligible"] = False
                if trace is not None and session.trace_info is not None:
                    analysis["trace"]["analyzed_target"] = session.trace_identity
                if control_experiment is not None and session.control_info is not None:
                    analysis["control_experiment"]["analyzed_target"] = session.control_identity
                if context is not None and getattr(session, "context_identity", None):
                    analysis["context"]["analyzed_target"] = session.context_identity
                    analysis["context"]["session_snapshot_id"] = session.snapshot_id
                    if "context" not in session.observation_errors:
                        analysis["context"]["status"] = "matched"
                inventory = session.inventory
            else:
                inventory = runner.inventory()
            if inventory.get("run_status") != "OK":
                raise GoError("Typed build inventory failed: " + str(inventory.get("diagnostics")))
            runner.refresh_downloaded_modules(inventory["modules"])
            analysis["loaded_modules"] = inventory["modules"]
            matched_context = analysis.get("context")
            if matched_context and matched_context.get("status") != "matched":
                matched_context = None
            selected = _assess_versions(report["findings"], profiles, analysis["findings"], runner, inventory,
                                        analysis.get("snapshot_id"), matched_context)
            _check_scenarios(selected, runner, session, mode=analysis_mode)
    except (GoError, ValueError, OSError, KeyError, TypeError) as exc:
        diagnostics.append({"code": "go_analysis_failed", "message": str(exc)})
    integrity_errors = _verify_build(runner, project, analysis) if runner else []
    diagnostics.extend(integrity_errors)
    if runner:
        analysis["commands"] = runner.commands
    if diagnostics:
        analysis["technical_result"]["status"] = "ERROR"
        _finish_partial_report(report, profiles, analysis, integrity_errors)
    for index, row in enumerate(analysis["findings"]):
        row["manual_review"] = review_priority(row, profiles[index] if index < len(profiles) else None, index)
    return analysis["technical_result"]["status"] == "COMPLETE"
