"""Narrow, typed entry contracts for domain objects on resolved Go paths."""

DOMAIN_ABSENCE_HANDLER = "domain.binding_absent"
MODELED_PROPERTIES = frozenset({
    "gjson.processing.document_consumed", "gjson.processing.document_origin",
    "compression.dictionary.input_externally_controlled", "compression.dictionary.encoding_uses_result",
    "compression.dictionary.repeat_index_fits_int64",
    "edwards.point.state", "system.resource_detection.provider", "web.hpack.encode_frame",
    "web.hpack.concurrent_table_size_update", "web.html.coalescing_appends",
    "web.html.literal_children_decision", "web.html.integration_point_has_fostered_foreign_ancestor",
    "web.http.forwarded_protocol", "web.http.initial_window_update_visits_each_stream",
    "web.http.message_part_processed", "web.http.trailer_entries_count_toward_header_limits",
    "web.http.response_framing_valid", "web.input.origin",
})

# These contracts describe only an object handled by that typed entry. They
# make no claim that traffic arrived, that the call returned, or that the
# listed entries exhaust every implementation of a protocol.
HTTP_ENTRIES = (
    ("golang.org/x/net", "http2", "(*Server).ServeConn", "server", "http2", ("web.http.connection", "web.http.exchange")),
    ("golang.org/x/net", "http2", "(*Transport).RoundTrip", "client", "http2", ("web.http.exchange",)),
    ("golang.org/x/net", "http2", "(*ClientConn).RoundTrip", "client", "http2", ("web.http.exchange",)),
    ("github.com/quic-go/quic-go", "http3", "(*Server).Serve", "server", "http3", ("web.http.exchange",)),
    ("github.com/quic-go/quic-go", "http3", "(*Server).ServeListener", "server", "http3", ("web.http.exchange",)),
    ("github.com/quic-go/quic-go", "http3", "(*Server).ServeQUICConn", "server", "http3", ("web.http.exchange",)),
    ("github.com/quic-go/quic-go", "http3", "(*Transport).RoundTrip", "client", "http3", ("web.http.exchange",)),
    ("github.com/quic-go/quic-go", "http3", "(*ClientConn).RoundTrip", "client", "http3", ("web.http.exchange",)),
)


def _contracts():
    for module, package, symbol, role, protocol, objects in HTTP_ENTRIES:
        for object_type in objects:
            yield object_type, module, f"{module}/{package}", symbol, {
                "web.http.implementation_module": module, "web.http.endpoint_role": role,
                "web.http.version": protocol}
    module = "golang.org/x/net"
    yield "web.http.exchange", module, module + "/http2", "(*clientConnReadLoop).handleResponse", {
        "web.http.implementation_module": module, "web.http.endpoint_role": "client",
        "web.http.version": "http2", "web.http.input_form": "response"}
    for symbol in ("Parse", "ParseWithOptions", "ParseFragment", "ParseFragmentWithOptions"):
        yield "web.html.parse", module, module + "/html", symbol, {"web.processing.action": "parse_html"}
    module = "go.opentelemetry.io/otel/sdk"
    yield "system.resource_detection", module, module + "/resource", "(hostIDDetector).Detect", {
        "go.operation.implementation_module": module}
    for module, package, object_type, names in (
        ("github.com/docker/docker", "github.com/docker/docker/daemon", "archive.operation",
         ("(*Daemon).ContainerExtractToDir", "(*Daemon).ContainerArchivePath", "(*Daemon).ContainerStatPath")),
        ("google.golang.org/grpc", "google.golang.org/grpc/internal/xds/httpfilter/rbac",
         "authorization.policy_processing", ("(builder).ParseFilterConfig", "(builder).ParseFilterConfigOverride")),
    ):
        for name in names:
            properties = {"go.operation.implementation_module": module}
            if object_type == "authorization.policy_processing":
                properties["authorization.policy_processing.phase"] = "configuration_interpretation"
            yield object_type, module, package, name, properties
    module = "github.com/docker/docker"
    yield "archive.operation", module, module + "/daemon", "(*Daemon).openContainerFS", {
        "go.operation.implementation_module": module, "archive.operation.phase": "destination_preparation"}


def _entry_evidence(session, module, package, symbol):
    key = (module, package, symbol)
    cache = getattr(session, "domain_entry_cache", None)
    if cache is None:
        cache = session.domain_entry_cache = {}
    if key in cache:
        return cache[key]
    selector = {"kind": "symbol", "component": "implementation", "package": package, "names": [symbol]}
    form = ("go_pointer_method" if symbol.startswith("(*") else
            "go_value_method" if symbol.startswith("(") else "go_function")
    # Session capabilities and the typed check itself remain authoritative.
    if not any(c["kind"] == "operation" and c["state"] == "reachable"
               and c["binding"]["symbol"]["form"] == form
               and ("names" not in c["binding"]["symbol"] or symbol in c["binding"]["symbol"]["names"])
               for c in session.capabilities):
        cache[key] = None
        return None
    req = {"protocol_version": "2.0.0", "query": "condition", "request_id": f"domain-static/{len(cache)}",
           "snapshot_id": session.snapshot_id, "project_ref": session.project_ref,
           "components": [{"id": "implementation", "ecosystem": "Go", "name": module}],
           "bindings": [{"id": "entry", "kind": "operation", "description": "Resolved typed domain entry",
                         "selector": selector}],
           "condition": {"id": "domain_entry", "kind": "operation",
                         "parameters": {"subject": "entry", "state": "reachable"},
                         "support": {"basis": "derived", "rationale": "Typed entry for this domain object.",
                                     "evidence": [{"source": "domain_contract", "locator": package + "." + symbol}]}}}
    result = session.check_request(req)
    basis = result["basis"]
    proof = None
    if result["status"] == "TRUE" and basis["code"] == "reachable_call_chain" and basis["evidence"]:
        proof = {"kind": "typed_path", "request_id": req["request_id"], "module": module,
                 "package": package, "symbol": symbol, "evidence": basis["evidence"],
                 "scope": "Object handled by the resolved entry if that operation occurs"}
    cache[key] = proof
    return proof


def static_domain_frames(scenario, session, profile=None):
    """Reuse typed reachability for properties of a supported entry path."""
    if not getattr(session, "extended_inventory", False):
        return
    scope = session.operation_scope
    packages = set(scope["initial_packages"]) | set(scope["outside_initial_packages"])
    modules = {m["Path"] for m in session.inventory["modules"] if not m.get("Replace")}
    bindings = {b["id"]: b["selector"] for b in scenario["bindings"]}
    requested = {}
    for condition in scenario["conditions"]:
        if condition["kind"] == "domain_property":
            params = condition["parameters"]
            requested.setdefault(params["subject"], set()).add(params["property"])
    if getattr(session, "domain_static", False) and any(MODELED_PROPERTIES & names for names in requested.values()):
        yield from _modeled_frames(profile, bindings, requested, session)
    for subject, properties in requested.items():
        obj = bindings[subject]
        # Only an object at the runtime root can be anchored to the modeled
        # entry. Nested, symbol- or role-scoped objects need an exact receipt.
        if (obj["kind"] != "domain_object" or "component" in obj
                or bindings[obj["context"]] != {"kind": "root_context", "name": "runtime"}):
            continue
        for object_type, module, package, symbol, facts in _contracts():
            if (obj["type"] != object_type or module not in modules or package not in packages
                    or not properties.intersection(facts)):
                continue
            if proof := _entry_evidence(session, module, package, symbol):
                if symbol == "(*Daemon).openContainerFS" and proof["evidence"][-1]["function"] not in {
                        f"(*{package}.Daemon).{op}" for op in
                        ("containerExtractToDir", "containerStatPath", "containerArchivePath")}:
                    continue
                frame = f"static:{proof['request_id']}:{subject}"
                yield frame, {subject: {"id": frame, "type": object_type, "properties": facts}}, proof


def _modeled_frames(profile, bindings, requested, session):
    modules = {c["id"]: c["name"] for c in (profile or {}).get("components", [])}
    for index, path in enumerate(session.domain_static_paths()):
        operation = path["operation"]
        facts, evidence = _path_values(path, session)
        for subject, properties in requested.items():
            if not properties.intersection(facts):
                continue
            chain = []
            owner = subject
            while bindings[owner]["kind"] == "domain_object":
                chain.append(owner)
                owner = bindings[owner]["context"]
            chain.reverse()
            parent = bindings[owner]
            if [bindings[item]["type"] for item in chain] != path["object_types"]:
                continue
            if any("component" in bindings[item] and modules.get(bindings[item]["component"]) != operation["module"]
                   for item in chain):
                continue
            if parent["kind"] == "symbol":
                if (modules.get(parent["component"]) != operation["module"]
                        or parent["package"] != operation["package"] or operation["symbol"] not in parent["names"]):
                    continue
            elif parent != {"kind": "root_context", "name": "runtime"}:
                continue
            elif sum(_runtime_object_types(name, bindings) == path["object_types"] for name in requested) != 1:
                continue  # A root-only receipt cannot distinguish two otherwise identical object bindings.
            frame = f"static:domain-static-paths:{index}"
            proof = {"kind": "typed_path", "request_id": "domain-static-paths", "model": path["model"],
                     **{key: operation[key] for key in ("module", "package", "symbol")},
                     "snapshot_id": session.snapshot_id, "evidence": evidence,
                     "scope": "Only this object on the evidenced conditional path"}
            obj = {"id": f"{frame}:{subject}", "type": bindings[subject]["type"], "properties": facts}
            yield frame, {subject: obj}, proof


def _runtime_object_types(subject, bindings):
    types = []
    while bindings[subject]["kind"] == "domain_object":
        types.append(bindings[subject]["type"])
        subject = bindings[subject]["context"]
    return list(reversed(types)) if bindings[subject] == {"kind": "root_context", "name": "runtime"} else None


def _path_values(path, session):
    key = "web.http.forwarded_protocol"
    evidence = path["evidence"]
    facts = path["properties"]
    value = facts.get(key)
    if path["model"] != "reverse-proxy-bound-server-protocol" or not isinstance(value, dict):
        return facts, evidence
    facts = {k: v for k, v in facts.items() if k != key}
    evidence = list(evidence)
    enabled = []
    for protocol in ("http1", "http2"):
        flag = value.get(protocol)
        if type(flag) is not bool:
            if (not isinstance(flag, dict) or set(flag) != {"file", "sha256", "key"}
                    or not all(isinstance(item, str) and item for item in flag.values())):
                return facts, evidence
            match = session.runner.repository_settings.embedded_boolean(flag)
            if match is None:
                return facts, evidence
            flag, point = match
            evidence.append(point)
        if flag:
            enabled.append(protocol)
    if len(enabled) == 1:
        facts[key] = enabled[0]
    return facts, evidence


def _polarity(node, negative=False):
    if "condition" in node:
        yield node["condition"], negative
    elif "not" in node:
        yield from _polarity(node["not"], not negative)
    else:
        for child in node.get("all", node.get("any", [])):
            yield from _polarity(child, negative)


def prove_absent_domain_bindings(scenario, rows, session):
    """Descendants of a required, impossible typed operation have no occurrence."""
    bindings = {b["id"]: b["selector"] for b in scenario["bindings"]}
    positive = set()
    negative = set()
    for ident, is_negative in _polarity(scenario["logic"]):
        (negative if is_negative else positive).add(ident)
    absent = {}
    for condition, row in zip(scenario["conditions"], rows, strict=True):
        scope = row.get("inspected_scope", {})
        if (condition["kind"] == "operation" and row["value"] == "FALSE"
                and row["basis"]["code"] in {"typed_call_absent", "declaring_package_absent"}
                and scope.get("snapshot_id") == session.snapshot_id and scope.get("covers_typed_build") is True):
            absent[condition["parameters"]["subject"]] = row
    if not absent:
        return
    for condition, row in zip(scenario["conditions"], rows, strict=True):
        ident = condition["id"]
        if (condition["kind"] != "domain_property" or ident not in positive or ident in negative
                or row["basis"]["code"] != "domain_observation_missing"):
            continue
        owner = condition["parameters"]["subject"]
        while bindings[owner]["kind"] == "domain_object":
            owner = bindings[owner]["context"]
        if parent := absent.get(owner):
            row.update(value="FALSE", status="FALSE", selected_handler=DOMAIN_ABSENCE_HANDLER,
                       basis={"code": "domain_binding_absent",
                              "reason": "No instance of the exact parent operation is possible in the selected build",
                              "evidence": parent["basis"]["evidence"],
                              "parent_condition": parent["condition_id"], "operation_binding": owner},
                       inspected_scope=parent["inspected_scope"])
