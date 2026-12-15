"""Object-local input evidence for linked hostname conversions."""

import re
import string


MODULE = "golang.org/x/net"
PACKAGE = MODULE + "/idna"
PROPERTIES = {"web.idna.label_encoding", "web.idna.decoded_character_set"}
STATIC_INPUT = "static_call_input"
WIRE_CLASS = "ascii_ldh_label"
_LDH = frozenset(string.ascii_lowercase + string.digits + "-")


def _wire_filter_status(rule):
    """Whether this individual filter preserves the whole lower-case LDH alphabet."""
    kind = rule["kind"]
    if kind == "conditional_rune_limit":
        preserves = rule["max_rune"] >= ord("z")
    elif kind == "smtp_mailbox_domain":
        preserves = all(chr(b) not in _LDH for b in rule["stop_bytes"])
    elif kind == "delimited_field" and rule.get("framing"):
        preserves = all(value and value[0] not in _LDH for value in
                        (rule["framing"]["end"], rule["separator"], rule.get("trim_prefix")))
    else:
        preserves = False
    return "preserves_wire_alphabet" if preserves else "undetermined"


def _valid_input_rule(rule):
    if not isinstance(rule, dict) or not isinstance(rule.get("evidence"), list) or not rule["evidence"]:
        return False
    if rule.get("kind") == "conditional_rune_limit":
        return (set(rule) == {"kind", "when_false", "max_rune", "evidence"}
                and isinstance(rule["when_false"], str) and bool(rule["when_false"].strip())
                and type(rule["max_rune"]) is int and 0 <= rule["max_rune"] <= 0x10ffff)
    if rule.get("kind") == "delimited_field":
        framing = rule.get("framing")
        return (rule.keys() <= {"kind", "separator", "trim_prefix", "skip_empty", "line_parameter", "framing", "evidence"}
                and isinstance(rule.get("separator"), str) and 0 < len(rule["separator"]) <= 16
                and isinstance(rule.get("trim_prefix", ""), str) and len(rule.get("trim_prefix", "")) <= 16
                and type(rule.get("skip_empty", False)) is bool
                and ("line_parameter" not in rule or type(rule["line_parameter"]) is int and rule["line_parameter"] >= 0)
                and ("framing" not in rule or isinstance(framing, dict) and set(framing) == {"prefix", "end", "source_parameter"}
                     and all(isinstance(framing[k], str) and 0 < len(framing[k]) <= 32 for k in ("prefix", "end"))
                     and type(framing["source_parameter"]) is int and framing["source_parameter"] == rule.get("line_parameter")
                     and bool(rule.get("trim_prefix")) and rule.get("skip_empty") is True))
    if rule.get("kind") == "smtp_mailbox_domain":
        stops = rule.get("stop_bytes")
        return (set(rule) == {"kind", "callback", "stop_bytes", "evidence"}
                and rule["callback"] in ("Mail", "Rcpt")
                and isinstance(stops, list) and 0 < len(stops) <= 256
                and all(type(b) is int and 0 <= b < 256 for b in stops) and stops == sorted(set(stops))
                and len(rule["evidence"]) >= 4)
    return False


def _smtp_input_evidence(origin, caller):
    source = caller.get("smtp_source")
    projection = origin.get("projection")
    if (not isinstance(source, dict) or set(source) != {"kind", "evidence"}
            or source["kind"] != "smtp_envelope_recipient" or not isinstance(projection, dict)
            or projection.get("delimiter_byte") != ord("@") or not projection.get("nonempty_fields_path")
            or origin.get("origin") != "call_result" or type(caller.get("forwarded_parameter")) is not int):
        return []
    evidence = source["evidence"]
    rules = caller.get("input_rules", [])
    if not isinstance(rules, list) or not all(isinstance(r, dict) for r in rules):
        return []
    recipients = [r for r in rules if r.get("kind") == "smtp_mailbox_domain" and r.get("callback") == "Rcpt"]
    relevant = [*recipients, *(r for r in rules if r.get("kind") == "conditional_rune_limit")]
    if (len(recipients) != 1 or not isinstance(evidence, list) or len(evidence) < 7 or
            any(_wire_filter_status(r) != "preserves_wire_alphabet" for r in relevant)):
        return []
    edges = recipients[0].get("evidence", [])
    if len(edges) < 4:
        return []
    keys = ("file", "sha256", "function", "line", "column")
    pairs = ((evidence[0], edges[-1]), (evidence[1], edges[-2]), (evidence[-2], edges[-3]),
             (evidence[-1], edges[0]), (evidence[-1], caller.get("site")))
    if any(not isinstance(a, dict) or not isinstance(b, dict) or any(a.get(k) != b.get(k) for k in keys)
           for a, b in pairs):
        return []
    return evidence


def _valid_point(point):
    return (isinstance(point, dict) and isinstance(point.get("sha256"), str)
            and re.fullmatch(r"[a-f0-9]{64}", point["sha256"]) is not None
            and all(isinstance(point.get(k), str) and point[k] for k in ("file", "function", "detail"))
            and all(type(point.get(k)) is int and point[k] > 0 for k in ("line", "column")))


def _ordered_local_points(*points):
    if not all(_valid_point(point) for point in points):
        return False
    for left, right in zip(points, points[1:]):
        if (any(left[k] != right[k] for k in ("file", "function", "sha256"))
                or (left["line"], left["column"]) >= (right["line"], right["column"])):
            return False
    return True


def validate_outbound_url_hosts(sites):
    """Validate application-side URL evidence; it carries no transport instance."""
    if not isinstance(sites, list) or len(sites) > 64:
        return False
    for site in sites:
        if (not isinstance(site, dict)
                or set(site) != {"parameter", "field", "client_method", "copy_site", "url_site", "submit_site", "changed_fields"}
                or type(site["parameter"]) is not int or site["parameter"] < 0
                or not isinstance(site["field"], str) or (site["field"] and not site["field"].isidentifier())
                or site["client_method"] not in ("Get", "Head", "Post")
                or not _ordered_local_points(site["copy_site"], site["submit_site"], site["url_site"])):
            return False
        fields = site["changed_fields"]
        if (not isinstance(fields, list) or any(f not in ("Path", "RawPath", "RawQuery") for f in fields)
                or fields != sorted(set(fields))):
            return False
    return True


def validate_host_input(item):
    origin = item["host_input"]
    if (item["operation"][:2] != [MODULE, PACKAGE] or item["operation"][2:] not in (["ToASCII"], ["ToUnicode"])
            or not isinstance(origin, dict) or origin.get("origin") not in {"expression", "constant", "parameter", "call_result"}):
        return False
    sources = origin.get("evidence")
    if not isinstance(sources, list) or not sources:
        return False
    if origin["origin"] == "parameter" or "parameter" in origin:
        if type(origin.get("parameter")) is not int or origin["parameter"] < 0:
            return False
    if origin["origin"] == "call_result" and (not isinstance(origin.get("producer"), str) or not origin["producer"]
            or type(origin.get("result_index")) is not int or origin["result_index"] < 0):
        return False
    site = item["site"]
    if not isinstance(sources[0], dict) or any(sources[0].get(k) != site[k] for k in ("file", "sha256", "function")):
        return False
    points = sources
    if "authority_source" in origin:
        authority = origin["authority_source"]
        if (origin["origin"] != "expression" or set(origin) != {"origin", "evidence", "authority_source"}
                or not isinstance(authority, dict) or not {"parameter", "evidence"} <= authority.keys()
                or not authority.keys() <= {"parameter", "evidence", "request_host_callers"}
                or type(authority["parameter"]) is not int or authority["parameter"] < 0):
            return False
        steps = authority["evidence"]
        if not isinstance(steps, list) or len(steps) != 2:
            return False
        if not _ordered_local_points(*steps, site):
            return False
        request_callers = authority.get("request_host_callers", [])
        if not isinstance(request_callers, list) or len(request_callers) > 8:
            return False
        for caller in request_callers:
            if (not isinstance(caller, dict) or caller.keys() - {"parameter_host_preserved"} != {"field", "call_site", "field_site"}
                    or ("parameter_host_preserved" in caller and caller["parameter_host_preserved"] is not True)
                    or caller["field"] not in ("http.Request.Host", "http.Request.URL.Host")
                    or not _ordered_local_points(caller["call_site"], caller["field_site"])):
                return False
    callers = origin.get("project_callers", [])
    if not isinstance(callers, list) or len(callers) > 8:
        return False
    for caller in callers:
        if (not isinstance(caller, dict) or "site" not in caller or
                ("forwarded_parameter" in caller and (type(caller["forwarded_parameter"]) is not int or caller["forwarded_parameter"] < 0))):
            return False
        points = [*points, caller["site"]]
        rules = caller.get("input_rules", [])
        if not isinstance(rules, list) or not all(_valid_input_rule(rule) for rule in rules):
            return False
        for rule in rules:
            pts = rule["evidence"]
            if not isinstance(pts[0], dict) or not isinstance(caller["site"], dict) or any(
                    pts[0].get(k) != caller["site"].get(k) for k in ("file", "sha256", "function")):
                return False
            points = [*points, *pts]
        if "file_source" in caller:
            src = caller["file_source"]
            if (not isinstance(src, dict) or set(src) != {"kind", "setting", "evidence"}
                    or src["kind"] != "configured_text_file" or not isinstance(src["setting"], str)
                    or not src["setting"].strip() or not isinstance(src["evidence"], list) or len(src["evidence"]) < 8
                    or origin.get("direct_at_caller_entry") is not True or origin.get("origin") != "parameter"
                    or len(rules) != 1 or rules[0]["kind"] != "delimited_field" or not rules[0].get("framing")
                    or _wire_filter_status(rules[0]) != "preserves_wire_alphabet"):
                return False
            tail = src["evidence"][-1]
            if not isinstance(tail, dict) or any(tail.get(k) != caller["site"].get(k)
                    for k in ("file", "sha256", "function", "line", "column")):
                return False
            points = [*points, *src["evidence"]]
        if "smtp_source" in caller:
            evidence = _smtp_input_evidence(origin, caller)
            if not evidence:
                return False
            points = [*points, *evidence]
    if "direct_at_caller_entry" in origin and (origin["origin"] != "parameter" or origin["direct_at_caller_entry"] is not True):
        return False
    if "projection" in origin:
        p = origin["projection"]
        if (origin["origin"] != "call_result" or not isinstance(p, dict) or p.get("kind") != "suffix_after_last_byte_or_empty"
                or type(p.get("delimiter_byte")) is not int or not 0 <= p["delimiter_byte"] <= 255
                or not isinstance(p.get("evidence"), list) or len(p["evidence"]) != 2):
            return False
        points = [*points, *p["evidence"]]
        if "nonempty_fields_path" in p:
            path = p["nonempty_fields_path"]
            if (not isinstance(path, dict) or set(path) != {"error_index", "return_site", "consumer_site"}
                    or type(path["error_index"]) is not int or path["error_index"] < 0
                    or path["error_index"] == origin["result_index"] or "parameter" not in origin
                    or len(sources) < 2):
                return False
            ret, consumer = path["return_site"], path["consumer_site"]
            location = ("file", "sha256", "function")
            if (not isinstance(ret, dict) or not isinstance(consumer, dict)
                    or ret.get("function") != origin["producer"]
                    or any(not isinstance(pt, dict) or any(pt.get(k) != ret.get(k) for k in location)
                           for pt in p["evidence"])
                    or any(consumer.get(k) != site.get(k) for k in (*location, "line", "column"))):
                return False
            points = [*points, ret, consumer]
    if "entry" in origin:
        entry = origin["entry"]
        if not isinstance(entry, dict) or not isinstance(entry.get("evidence"), list) or not entry["evidence"]:
            return False
        if set(entry) == {"text", "evidence"}:
            if not isinstance(entry["text"], str) or not 0 < len(entry["text"].encode("utf-8")) <= 253:
                return False
        elif (set(entry) not in ({"argv_index", "evidence"}, {"argv_index", "wire_class", "evidence"})
              or type(entry.get("argv_index")) is not int or not 1 <= entry["argv_index"] <= 64
              or ("wire_class" in entry and entry["wire_class"] != WIRE_CLASS)):
            return False
        last = entry["evidence"][-1]
        if not isinstance(last, dict) or any(last.get(k) != site[k] for k in ("file", "sha256", "function", "line", "column")):
            return False
        points = [*points, *entry["evidence"]]
    return all(_valid_point(p) for p in points)


def _label_facts(name):
    """Classify existing DNS labels without calling the target's IDNA implementation."""
    labels = name.removesuffix(".").split(".")
    if any(not label.isascii() or not re.fullmatch(r"[a-zA-Z0-9-]{1,63}", label) for label in labels):
        return
    facts = []
    for label in labels:
        if label.lower().startswith("xn--"):
            body = label[4:].lower().encode("ascii")
            try:
                decoded = body.decode("punycode")
                if not decoded or decoded.encode("punycode") != body:
                    return
            except UnicodeError:
                return
            encoding = "punycode"
        else:
            if label.startswith("-") or label.endswith("-"):
                return
            encoding, decoded = "literal", label
        facts.append({"web.idna.label_encoding": encoding,
                      "web.idna.decoded_character_set": "ascii_only" if decoded.isascii() else "contains_non_ascii"})
    yield from facts


def _admitted_labels(entry):
    if "text" in entry:
        yield from enumerate(_label_facts(entry["text"]))
    else:
        # A scalar argv slot passed intact admits entire short raw labels. The
        # basic and extended repertoires both exist in raw Punycode. These are
        # alternative inputs, not four observed properties of a single run.
        for encoding in ("literal", "punycode"):
            for repertoire in ("ascii_only", "contains_non_ascii"):
                if entry.get("wire_class") == WIRE_CLASS and encoding == "literal" and repertoire != "ascii_only":
                    continue
                yield 0, {"web.idna.label_encoding": encoding, "web.idna.decoded_character_set": repertoire}


def inspect_host_inputs(profile, scenario, rows, session):
    """Keep provenance even when the value accepted at the call cannot be established."""
    if scenario.get("constraints") or not getattr(session, "executable_operations_supported", False):
        return []
    selectors = {b["id"]: b["selector"] for b in scenario["bindings"]}
    modules = {c["id"]: c["name"] for c in profile["components"]}
    subjects = {}
    for condition, row in zip(scenario["conditions"], rows, strict=True):
        p = condition["parameters"]
        if condition["kind"] != "domain_property" or p["property"] not in PROPERTIES:
            continue
        obj = selectors[p["subject"]]
        if obj["kind"] != "domain_object" or obj["type"] != "web.host.conversion":
            continue
        op = selectors[obj["context"]]
        if (op["kind"] == "symbol" and op["package"] == PACKAGE and modules[op["component"]] == MODULE
                and obj.get("component", op["component"]) == op["component"]):
            subjects.setdefault(p["subject"], []).append(row)
    if not subjects:
        return []
    inventory = session.executable_scope() or {}
    frames = []
    for subject, conditions in subjects.items():
        binding = selectors[subject]["context"]
        names = selectors[binding]["names"]
        seen = set()
        sites = ((collection, index, item) for collection in ("host_entry_calls", "inline_calls")
                 for index, item in enumerate(inventory.get(collection, ())))
        for collection, index, item in sites:
            origin = item.get("host_input")
            module, package, name = item["operation"]
            if not origin or (module, package) != (MODULE, PACKAGE) or name not in names:
                continue
            site = item["site"]
            key = (name, site["file"], site["sha256"], site["line"], site["column"])
            if key in seen:
                continue
            seen.add(key)
            # The argument receipt in the snapshot is shared by all predicates.
            ref = (f"/analysis/commands/{session.runner.commands.index(session.record)}"
                   f"/executable_scope/proof/{collection}/{index}/host_input")
            entry = origin.get("entry")
            unrestricted = entry is not None and "argv_index" in entry
            narrowed = bool(getattr(session, "context_info", None) or getattr(session, "source_review", None))
            if unrestricted and narrowed:
                entry = None
            source_ref = None
            boundary = None
            if not entry and not narrowed and origin.get("direct_at_caller_entry"):
                for ci, caller in enumerate(origin.get("project_callers", [])):
                    source = caller.get("file_source")
                    rules = caller.get("input_rules", [])
                    if (source and source["kind"] == "configured_text_file" and len(rules) == 1
                            and rules[0]["kind"] == "delimited_field" and rules[0].get("framing")
                            and _wire_filter_status(rules[0]) == "preserves_wire_alphabet"):
                        source_ref = f"{ref}/project_callers/{ci}/file_source"
                        boundary = source["kind"]
                        entry = {"wire_class": WIRE_CLASS,
                                 "evidence": [*source["evidence"], *rules[0]["evidence"], caller["site"], site]}
                        break
            if not entry and not narrowed:
                for ci, caller in enumerate(origin.get("project_callers", [])):
                    points = _smtp_input_evidence(origin, caller)
                    if points:
                        source_ref = f"{ref}/project_callers/{ci}/smtp_source"
                        boundary = caller["smtp_source"]["kind"]
                        projection = origin["projection"]
                        success = projection["nonempty_fields_path"]
                        entry = {"wire_class": WIRE_CLASS, "evidence": [
                            *points, *origin["evidence"][1:], *projection["evidence"],
                            success["return_site"], success["consumer_site"]]}
                        break
            checks = [
                {"kind": rule["kind"], "coverage": "local_filter", "wire_class": WIRE_CLASS,
                 "class_filter_result": _wire_filter_status(rule),
                 "proof_ref": f"{ref}/project_callers/{ci}/input_rules/{ri}"}
                for ci, caller in enumerate(origin.get("project_callers", []))
                for ri, rule in enumerate(caller.get("input_rules", []))
            ]
            path = origin.get("projection", {}).get("nonempty_fields_path")
            local_path = None
            if path:
                local_path = {"precondition": "nonempty_fields_around_last_delimiter",
                              "delimiter_byte": origin["projection"]["delimiter_byte"],
                              "result": "unchanged_suffix_reaches_call",
                              "proof_ref": f"{ref}/projection/nonempty_fields_path"}
            elif "authority_source" in origin:
                authority = origin["authority_source"]
                local_path = {"operation": "net.SplitHostPort", "parameter": authority["parameter"],
                              "on_success": "host_component", "on_error": "original_parameter",
                              "proof_ref": f"{ref}/authority_source"}
                if authority.get("request_host_callers"):
                    local_path["request_host_callers"] = [
                        {"field": caller["field"], "proof_ref": f"{ref}/authority_source/request_host_callers/{i}",
                         **({"parameter_host_preserved": True} if caller.get("parameter_host_preserved") else {})}
                        for i, caller in enumerate(authority["request_host_callers"])]
            for row in conditions:
                row.setdefault("static_input_sources", []).append({
                    "operation_binding": binding, "origin": origin["origin"], "proof_ref": ref,
                    **({"local_input_path": local_path} if local_path else {}),
                    **({"input_filters": checks} if checks else {}),
                    **({"source_ref": source_ref, "input_boundary": boundary} if source_ref else {}),
                    "admission": ("unresolved" if not entry else "filtered_input_class" if entry.get("wire_class") else
                                  "unrestricted_process_argument" if unrestricted else "entry_constant")})
            if not entry:
                continue
            for variant, (label, properties) in enumerate(_admitted_labels(entry)):
                frame = f"static-host:{binding}:{subject}:{collection}:{index}:{variant}"
                proof = {"kind": STATIC_INPUT, "operation_binding": binding, "site": item["site"],
                         "frame": frame, "elf_sha256": inventory["elf_sha256"], "snapshot_id": session.snapshot_id,
                         "input_ref": ref, "label_index": label, "evidence": entry["evidence"]}
                if entry.get("wire_class"):
                    proof["wire_class"] = entry["wire_class"]
                    if source_ref:
                        proof["source_ref"] = source_ref
                frames.append((frame, {subject: {"id": frame, "type": "web.host.conversion",
                                                  "properties": properties}}, proof))
    return frames
