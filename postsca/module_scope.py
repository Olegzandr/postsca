"""Check whether an exact Go library has any implementation in the selected executable."""
HANDLER = "go.executable_module"
# Exact affirmative contract used in admitted profiles predating a typed
# baggage-extraction object. A different statement has no automatic meaning.
OTEL_BAGGAGE_INPUT = ("A reachable application or dependency path supplies this exchange's baggage header field-values "
                      "to multi-value baggage extraction implemented by go.opentelemetry.io/otel.")


def absent_library(module, session):
    # A source review describes an input at a linked call. It cannot change
    # which modules contributed code to either executable.
    if (not getattr(session, "executable_scope_supported", False) or module == "stdlib"
            or any(getattr(session, key, None) for key in
                   ("trace_info", "control_info", "context_info", "observation_errors"))):
        return None
    selected = [m for m in session.runner.modules if m["Path"] == module]
    loaded = session.inventory
    if (len(selected) != 1 or not selected[0].get("Version") or selected[0].get("Main") or selected[0].get("Replace")
            or loaded.get("run_status") != "OK" or not loaded.get("modules")
            or any(m["Path"] == module or m.get("Replace") for m in loaded["modules"])):
        return None
    graph, scope = session.runner.build_package_graph, session.operation_scope
    roots = set(scope["initial_packages"])
    if (graph.get("error") or len(roots) != 1 or graph["roots"] != roots or scope["outside_executable_builds"]
            or scope["opaque_initial_packages"] or set(graph["packages"]) != roots.union(scope["outside_initial_packages"])
            or module in graph["packages"].values()):
        return None
    proof = session.executable_scope() or {}
    image = proof.get("linked_module_inventory")
    if not image or image["root"] not in roots:
        return None
    owners = set(graph["packages"].values()) - {"stdlib"}
    if (graph["packages"][image["root"]] != image["main"] or owners != set(image["modules"])
            or owners != {m["Path"] for m in loaded["modules"]}):
        return None
    index = session.runner.commands.index(session.record)
    return {"value": "FALSE", "module": module, "selected_version": selected[0]["Version"],
            "snapshot_id": session.snapshot_id, "root": image["root"], "package_count": len(graph["packages"]),
            "graph_ref": graph["command_ref"], "typed_modules_ref": "/analysis/loaded_modules",
            "proof_ref": f"/analysis/commands/{index}/executable_scope/proof/linked_module_inventory"}


def _requires_owner(condition, owner, selectors):
    p = condition["parameters"]
    obj = selectors.get(p.get("subject"), {})
    if condition["kind"] == "operation":
        package = obj.get("package", "")
        return (p.get("state") in {"executed", "reachable"} and obj.get("kind") == "symbol"
                and obj.get("component") == owner["id"]
                and (package == owner["name"] or package.startswith(owner["name"] + "/")))
    if (obj.get("kind") != "domain_object" or obj.get("component", owner["id"]) != owner["id"]
            or selectors.get(obj.get("context")) != {"kind": "root_context", "name": "runtime"}):
        return False
    if condition["kind"] == "manual_observation":
        return (owner["name"] == "go.opentelemetry.io/otel" and obj["type"] == "web.http.exchange"
                and p.get("fact") == OTEL_BAGGAGE_INPUT)
    return (condition["kind"] == "domain_property" and p["property"] in
            {"web.http.implementation_module", "go.operation.implementation_module"}
            and p["operator"] == "eq" and p["expected"] == {"literal": owner["name"]})


def observe_absent_module(profile, scenario, rows, session):
    """Refute only owner-specific execution requirements in a closed executable."""
    if not getattr(session, "executable_scope_supported", False) or len(scenario["component_refs"]) != 1:
        return
    owner = next(c for c in profile["components"] if c["id"] == scenario["component_refs"][0])
    if owner["ecosystem"] != "Go":
        return
    selectors = {b["id"]: b["selector"] for b in scenario["bindings"]}
    pending = []
    for c, row in zip(scenario["conditions"], rows, strict=True):
        if c["support"]["basis"] == "hypothesis" or not _requires_owner(c, owner, selectors):
            continue
        if (row.get("status") == "TRUE" or any(observation.get("value") == "TRUE" for observation
                in row.get("basis", {}).get("object_observations", []))):
            return
        if (row.get("status") == "UNKNOWN" and row.get("completion") in {"completed", "not_dispatched"}
                and "effective_basis" not in row):
            selector = selectors[c["parameters"]["subject"]]
            pending.append((row, selector.get("package") if c["kind"] == "operation" else None))
    if not pending:
        return
    receipt = absent_library(owner["name"], session)
    if not receipt:
        return
    for row, package in pending:
        # A separately versioned nested module can own this exact import path.
        if package and package in session.runner.build_package_graph["packages"]:
            continue
        if row.get("selected_handler") is not None:
            row["previous_check"] = {k: row[k] for k in ("selected_handler", "status", "basis")}
        row.update(value="FALSE", status="FALSE", completion="completed", selected_handler=HANDLER,
                   inspected_scope=receipt, basis={"code": "component_implementation_absent", "evidence": [],
                   "reason": f"В полном графе пакетов и в обеих сборках отсутствует код {owner['name']}, "
                             "необходимый для этой операции в процессе."})
