"""Project pairs of symbol entry events observed in a single runtime stream."""
from .profile_bindings import go_symbol_form


def sequence_descriptor(request):
    p = request["condition"]["parameters"]
    bindings = {b["id"]: b["selector"] for b in request["bindings"]}
    if len(p["events"]) != 2 or bindings[p["context"]] != {"kind": "root_context", "name": "runtime"}:
        return None
    desc = {"kind": "sequence", "relation": p["relation"],
            "binding": {"subject": "two_symbol_events", "at": "runtime_trace", "source": "recorded_order"}}
    events = p["events"]
    if p["relation"] == "immediately_precedes":
        stream = p["stream"]
        if stream["context"] != p["context"]:
            return None
        desc["operand"] = stream["intermediate"]["mode"]
        events = stream["events"]
    elif p["relation"] != "precedes" or "stream" in p:
        return None
    components = {c["id"]: c for c in request["components"]}
    for event_id in events:
        selector = bindings[event_id]
        if selector["kind"] != "event":
            return None
        op = bindings[selector["of"]]
        if (op["kind"] != "symbol" or len(op["names"]) != 1 or not go_symbol_form(op["names"][0])
                or components[op["component"]]["ecosystem"] != "Go"):
            return None
    return desc
