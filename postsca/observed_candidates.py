"""Evaluate functional observations within the identities asserted by their recorder."""


def _site_key(scope):
    site = scope.get("site")
    if site:
        return tuple(site[k] for k in ("binding", "file", "sha256", "line", "column"))
    return None


def _instance_key(fact):
    scope = fact["scope"]
    kind = scope["kind"]
    run = scope.get("run_id")
    document = scope.get("context_scope", {}).get("sha256")
    if kind == "domain_object_instance":
        return (kind, scope["frame"])
    if kind == "decision" and run and document and _site_key(scope):
        decision = scope["decision"]
        return (kind, document, run, decision["instance_id"], _site_key(scope),
                decision["principal"], decision["resource"], decision["action"])
    if kind == "event_pair" and run and scope.get("raw_sha256"):
        p = scope["pair"]
        return (kind, scope["trace_sha256"], scope["raw_sha256"], run, p["first"], p["second"],
                p["first_stream"], p["second_stream"], tuple(p["first_objects"]), tuple(p["second_objects"]))
    if kind == "trial" and run and document:
        trial = scope["trial"]
        return (kind, document, run, scope["scope_id"], trial["object_id"], trial["instance_id"],
                trial.get("check_step"), trial.get("reject_step"), trial.get("operation_step"))
    # A coverage window, a finite domain or a context value is independently scoped.
    # Other conditions in that file need their own proof of compatibility.
    return (kind, fact["fact_id"])


def _add(candidate, fact, relation):
    ident = fact["condition_id"]
    existing = candidate["facts"].get(ident)
    if existing is None:
        candidate["facts"][ident] = {
            "value": fact["value"], "fact_ids": [fact["fact_id"]], "relation": relation,
            "request_id": fact["request_id"], "proof_ref": fact["proof_ref"]}
    else:
        existing["fact_ids"].append(fact["fact_id"])
        if existing["value"] != fact["value"]:
            existing.update(value="UNKNOWN", reason="Conflicting results in this observation scope")


def observation_candidates(ledger):
    snapshot = ledger["snapshot_id"]
    present = {}
    build = []
    groups = {}
    decision_sites = {}
    scopes = {"decision", "event_pair", "trial", "trace_run", "experiment", "target_context", "domain_object_instance",
              "finite_suite", "observed_pairs", "build_configuration", "receiver_state_if_reached"}
    for fact in ledger["facts"]:
        if fact["snapshot_id"] != snapshot:
            continue
        scope = fact["scope"]
        kind = scope["kind"]
        if kind == "static_site" and fact["handler"] == "operation.present" and fact["value"] == "TRUE":
            present.setdefault(_site_key(scope), []).append(fact)
        if kind in ("build_configuration", "build_package_graph") and fact["value"] != "UNKNOWN":
            build.append(fact)
        if kind not in scopes or fact["handler"] is None:
            continue
        key = _instance_key(fact)
        frame = groups.setdefault(key, {
            "candidate_id": fact["fact_id"] + "/observation", "snapshot_id": snapshot,
            "scope_fact_id": fact["fact_id"], "scope_kind": kind, "facts": {},
            "joint_feasibility": "UNKNOWN",
            "joint_reason": "The recorder establishes a bounded observation. No joint scenario proof covers its remaining constraints."})
        _add(frame, fact, "same_domain_frame" if kind == "domain_object_instance" else "observed_in_scope")
        if kind == "decision" and len(key) > 2:
            decision_sites[key] = _site_key(scope)
    for key, frame in groups.items():
        for fact in build:
            if fact["scope"]["kind"] == "build_package_graph" and frame["scope_kind"] != "domain_object_instance":
                continue
            if fact["condition_id"] not in frame["facts"]:
                _add(frame, fact, "invariant_of_selected_build")
        if key in decision_sites:
            # Only the typed presence of the exact invocation is invariant across
            # calls at that site. A receiver state or argument value can vary.
            for fact in present.get(decision_sites[key], ()):
                _add(frame, fact, "typed_site_of_recorded_invocation")
    return list(groups.values())


def link_candidate_facts(ledger, candidates):
    """Use the same effective evidence for the engine and its report."""
    by_request = {}
    for entry in ledger["facts"]:
        by_request.setdefault(entry["request_id"], []).append(entry)
    for candidate in candidates:
        for condition_id, fact in candidate["facts"].items():
            entries = by_request.get(fact["request_id"], [])
            source = fact.get("evidence_pointer")
            matches = [e for e in entries if e["condition_id"] == condition_id
                       and e["snapshot_id"] == candidate["snapshot_id"] and
                       (source is None or e["proof_ref"] == e["result_ref"] + source)]
            if len(matches) == 1:
                entry, = matches
                fact.update(fact_id=entry["fact_id"], proof_ref=entry["proof_ref"])
                if fact["value"] == "UNKNOWN" or fact["value"] == entry["value"]:
                    continue
            fact.update(value="UNKNOWN", reason="No unique correlated ledger fact supports this candidate value")
            candidate["joint_feasibility"] = "UNKNOWN"
