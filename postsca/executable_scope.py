"""Build-scoped disproofs of runtime scenarios. Package membership stays true."""
from .engine import evaluate_logic
from .exclusion_coverage import guarded_groups, html_parser_entries, logic_for_build

NET = "golang.org/x/net"
TEXT = "golang.org/x/text"
HTTP2 = NET + "/http2"
HTML = NET + "/html"
HTML_OPERATIONS = frozenset({"Parse", "ParseFragment", "ParseWithOptions", "ParseFragmentWithOptions",
                             "Render", "(*Tokenizer).Next", "(*Tokenizer).readTag", "(*parser).addText",
                             "(*parser).fosterParent", "childTextNodesAreLiteral"})
IDNA = NET + "/idna"
PROXY = frozenset((NET + "/http/httpproxy", NET + "/proxy"))
NORM = TEXT + "/unicode/norm"
# This legacy statement has an exact, published meaning. Other free text has
# no handler. Never infer operations or necessary packages by substring.
SETTINGS = ("The golang.org/x/net/http2 transport processes received HTTP/2 SETTINGS frames "
            "containing SETTINGS_MAX_FRAME_SIZE with a value of 0.")


def scope_disproof(profile, scenario, session):
    if (not getattr(session, "executable_scope_supported", False) or
            any(getattr(session, name, None) for name in ("trace_info", "context_info", "control_info"))):
        return None
    owners = [c for c in profile["components"] if c["id"] in scenario["component_refs"]]
    if len(owners) != 1 or owners[0]["ecosystem"] != "Go":
        return None
    owner = owners[0]
    packages = {NET: [frozenset([HTML]), frozenset([HTTP2]), frozenset([IDNA]), PROXY], TEXT: [frozenset([NORM])],
                "stdlib": [frozenset(["net/http"])]}.get(owner["name"], [])
    bindings = {b["id"]: b["selector"] for b in scenario["bindings"]}
    clauses = [c for c in scenario["conditions"] if c["support"]["basis"] != "hypothesis"]
    logic = scenario["logic"]
    for c in clauses:
        p = c["parameters"]
        if (c["kind"] != "environment" or p.get("feature") != "go.build.packages" or
                p.get("operator") != "contains_any" or
                bindings.get(p.get("subject")) != {"kind": "root_context", "name": "build"} or
                evaluate_logic(logic, {c["id"]: "FALSE"}) != "FALSE"):
            continue
        paths = frozenset(p["expected"]["literal"])
        if paths not in packages:
            continue
        if paths == {HTML} or paths == {NORM}:
            family = _family_disproof(paths, owner, clauses, bindings, logic, session)
            if family:
                return family
        cases = _cases(paths, owner["id"], clauses, bindings, logic)
        if not cases:
            continue
        # Only this audited parser family has executable coverage for a
        # closed-entry group independent of the release in the profile.
        guards = []
        if paths == {HTML}:
            guards = [{"logic_pointer": path, "status": "complete", "version": "v0.7.0",
                       "scope": "no parser can execute, including alternative entry points"}
                      for path, node in guarded_groups(logic, "/logic")
                      if node["exclusion_coverage"]["component"] == owner["id"]
                      and html_parser_entries(node["exclusion_coverage"], scenario)]
        executable_logic = logic_for_build(logic, "/logic", guards)
        if any(evaluate_logic(executable_logic, {k: "FALSE" for k in case["false_conditions"]}) != "FALSE"
               for case in cases):
            continue
        proof = session.executable_scope()
        if not proof:
            continue
        if "net/http" in paths:
            if not proof["limiter_order"]:
                continue
            code = "body_limiter_header_order"
        else:
            if not paths.issubset(proof["closed_packages"]):
                continue
            if guards and proof["closed_packages"][HTML] != "602aca62d0d3c3cd99c40f003a15ea5af08a51aed2d89c6b4cbd564e2284d7c1":
                continue
            code = "affected_implementation_not_executable"
        return {"code": code, "module": owner["name"], "packages": sorted(paths),
                "snapshot_id": session.snapshot_id, "cases": cases, "runtime_coverage": guards,
                "proof_ref": f"/analysis/commands/{session.runner.commands.index(session.record)}/executable_scope/proof"}
    return None


def _condition_family(condition, bindings, owner, paths):
    p = condition["parameters"]
    subject = bindings.get(p.get("subject"), {})
    if paths == {NORM}:
        if (condition["kind"] == "domain_property" and subject.get("type") == "web.text.input"
                and subject.get("component", owner) == owner
                and bindings.get(subject.get("context")) == {"kind": "root_context", "name": "runtime"}
                and p.get("property") == "web.text.normalization_engine" and p.get("operator") == "eq"
                and p.get("expected") == {"literal": "xtext_norm_iter"}):
            return "norm_iter"
        return None
    if not _requires_html_execution(condition, bindings, owner):
        return None
    if condition["kind"] == "domain_property":
        if subject["type"] == "web.html.node":
            subject = bindings[subject["context"]]
        # A tokenizer client can execute even if the linked program never
        # creates a DOM. Keep its observations independent of DOM parsing.
        return {"web.html.parse": "html_dom_parse", "web.html.render": "html_render"}.get(subject["type"])
    if condition["kind"] == "operation":
        names = set(subject["names"])
        if names <= {"Parse", "ParseFragment", "ParseWithOptions", "ParseFragmentWithOptions",
                     "(*parser).addText", "(*parser).fosterParent"}:
            return "html_dom_parse"
        if names <= {"Render", "childTextNodesAreLiteral"}:
            return "html_render"
    return None


def _family_disproof(paths, owner, clauses, bindings, logic, session):
    by_condition = {c["id"]: family for c in clauses
                    if (family := _condition_family(c, bindings, owner["id"], paths))}
    if not by_condition:
        return None
    proof = session.executable_scope() or {}
    absent = proof.get("absent_families", {})
    blocked = [cid for cid, family in by_condition.items()
               if family in absent and absent[family].get("package") in paths]
    if evaluate_logic(logic_for_build(logic, "/logic", []), dict.fromkeys(blocked, "FALSE")) != "FALSE":
        return None
    return {"code": "affected_implementation_not_executable", "module": owner["name"],
            "packages": sorted(paths), "snapshot_id": session.snapshot_id,
            "cases": [{"scope": "linked implementations in the selected executable",
                       "false_conditions": blocked, "families": sorted({by_condition[c] for c in blocked})}],
            "proof_ref": f"/analysis/commands/{session.runner.commands.index(session.record)}/executable_scope/proof"}


def _cases(paths, owner, clauses, bindings, logic):
    if paths == {HTML}:
        blocked = [c["id"] for c in clauses if _requires_html_execution(c, bindings, owner)]
        return [{"scope": "executions of the affected HTML parser, tokenizer or renderer",
                 "false_conditions": blocked}] if blocked else []
    properties = []
    blocked = []
    http2_versions = []
    for c in clauses:
        p = c["parameters"]
        if c["kind"] == "source_stated" and HTTP2 in paths and p.get("statement") == SETTINGS:
            blocked.append(c["id"])
        if c["kind"] != "domain_property" or p.get("operator") != "eq":
            continue
        obj = bindings[p["subject"]]
        if obj["kind"] != "domain_object":
            continue
        parent = bindings[obj["context"]]
        if parent != {"kind": "root_context", "name": "runtime"} and not (
                IDNA in paths and parent.get("kind") == "symbol" and parent["component"] == owner
                and parent["package"] == IDNA and set(parent["names"]) <= {"ToASCII", "ToUnicode"}):
            continue
        prop, lit = p["property"], p["expected"]["literal"]
        if "net/http" in paths and obj["type"] == "web.http.exchange":
            properties.append((p["subject"], prop, lit, c["id"]))
        if (HTTP2 in paths and obj["type"] in ("web.http.exchange", "web.http.connection") and
                prop == "web.http.version" and lit == "http2"):
            http2_versions.append(c["id"])
        if ((HTTP2 in paths and (obj["type"], prop, lit) in (
                ("web.http.exchange", "web.http.trailer_entries_count_toward_header_limits", False),
                ("web.http.exchange", "web.http.response_framing_valid", False),
                ("web.http.exchange", "web.http.handler_reads_reset_buffer", True),
                ("web.http.connection", "web.http.initial_window_update_visits_each_stream", True),
                ("web.http.encoder", "web.hpack.encode_frame", "response_headers"))) or
            (IDNA in paths and obj["type"] == "web.host.conversion" and prop == "web.idna.decoded_character_set"
             and lit == "ascii_only") or
            (paths == PROXY and obj["type"] == "web.proxy.decision" and prop == "web.proxy.host_pattern_evaluated" and lit is True) or
            (NORM in paths and obj["type"] == "web.text.input" and prop == "web.text.normalization_engine" and lit == "xtext_norm_iter")):
            blocked.append(c["id"])
    if "net/http" not in paths:
        if http2_versions and evaluate_logic(logic, {i: "FALSE" for i in http2_versions}) != "FALSE":
            return []
        if HTTP2 in paths and not http2_versions and not any(c["kind"] == "source_stated" and
                c["parameters"].get("statement") == SETTINGS for c in clauses):
            return []
        return [{"scope": "executions of the affected implementation in this build", "false_conditions": blocked}] if blocked else []
    for subj, prop, lit, cid in properties:
        if prop != "web.http.response_header_write_overlap" or lit is not True:
            continue
        associated = [(p, v, i) for subject, p, v, i in properties if subject == subj]
        if not all(any(p == field and v == expected and evaluate_logic(logic, {i: "FALSE"}) == "FALSE"
                       for p, v, i in associated) for field, expected in
                   (("web.http.version", "http1"), ("web.http.endpoint_role", "server"))):
            continue
        limits = [i for p,v,i in associated if p == "web.http.body_limiter" and v in ("max_bytes_reader", "max_bytes_handler")]
        if limits:
            return [{"scope": "the only live limited read, in globalOptionsHandler", "false_conditions": [cid]},
                    {"scope": "all other HTTP/1 server exchanges", "false_conditions": limits}]
    return []


def _requires_html_execution(condition, bindings, owner):
    """Match runtime events, including properties of a node at such an event."""
    kind, p = condition["kind"], condition["parameters"]
    if kind == "source_stated":
        return p.get("statement") == "The affected HTML parser processes HTML content supplied by an attacker."
    subject = bindings.get(p.get("subject"), {})
    def html_operation(selector):
        return (selector.get("kind") == "symbol" and selector.get("package") == HTML
                and selector.get("component") == owner and bool(selector.get("names"))
                and set(selector["names"]) <= HTML_OPERATIONS)
    if kind == "operation":
        return p["state"] in ("reachable", "executed") and html_operation(subject)
    if kind != "domain_property" or subject.get("kind") != "domain_object":
        return False
    if subject.get("component", owner) != owner:
        return False
    tested = (subject.get("type"), p.get("property"), p.get("operator"), p.get("expected", {}).get("literal"))
    if tested not in (
            ("web.html.parse", "web.processing.action", "eq", "parse_html"),
            ("web.html.render", "web.processing.action", "eq", "render_html"),
            ("web.html.token", "web.html.token_recipient", "eq", "direct_tokenizer_client"),
            ("web.html.node", "web.html.literal_children_decision", "eq", "literal_text"),
            ("web.html.node", "web.html.coalescing_appends", "gt", 1),
            ("web.html.node", "web.html.duplicate_name_count", "gt", 0)):
        return False
    # A node property alone says nothing about which library processed it.
    # Require a typed parse/render/token context owned by this component.
    event = bindings.get(subject.get("context"), {}) if subject.get("type") == "web.html.node" else subject
    if event.get("kind") != "domain_object" or event.get("component", owner) != owner:
        return False
    if event.get("type") not in {"web.html.parse", "web.html.render", "web.html.token"}:
        return False
    parent = bindings.get(event.get("context"), {})
    # Parse provenance may be modeled at a downstream render. It still
    # requires the source parser, even when the consumer is a browser.
    if (event["type"] == "web.html.parse" and parent.get("kind") == "domain_object"
            and parent.get("type") == "web.html.render" and parent.get("component", owner) == owner):
        upstream = bindings.get(parent.get("context"), {})
        if upstream == {"kind": "role", "role": "html.render"} or html_operation(upstream):
            return True
    return parent == {"kind": "root_context", "name": "runtime"} or html_operation(parent)
