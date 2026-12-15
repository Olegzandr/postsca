"""Describe a selection of named fields within one explicit context root."""


def environment_paths(request):
    p = request["condition"]["parameters"]
    selectors = {b["id"]: b["selector"] for b in request["bindings"]}
    at = p["at"]
    if selectors[at]["kind"] != "root_context":
        return None

    def path_from_root(identifier):
        path = []
        while identifier != at:
            selector = selectors[identifier]
            if selector["kind"] == "element":
                key = selector["key"].get("literal")
                if not isinstance(key, str):
                    return None
                path.append(key)
            elif selector["kind"] == "member":
                path.extend(reversed(selector["path"]))
            else:
                return None
            identifier = selector["of"]
        return tuple(reversed(path)) or None

    expected = p["expected"]
    subject = path_from_root(p["subject"])
    operand = path_from_root(expected["binding"]) if "binding" in expected else None
    if not subject or ("binding" in expected and not operand):
        return None
    return selectors[at]["name"], subject, operand


def environment_descriptor(request):
    if environment_paths(request) is None:
        return None
    p = request["condition"]["parameters"]
    return {"kind": "environment", "feature": p["feature"], "operator": p["operator"],
            "operand": "feature" if "binding" in p["expected"] else "literal",
            "binding": {"subject": "context_member", "at": "same_root_context"}}
