"""Use an explicitly supplied source review of one admissible input at one linked call."""
from collections import Counter
from hashlib import sha256
import json
from pathlib import Path

from .engine import evaluate_logic


KIND = "reviewed_call_input"
SITE_FIELDS = ("file", "line", "column", "sha256", "function")
# These describe the input label independently of the conversion's result.
# A review of admissible inputs cannot attest behavior, effects or access decisions.
INPUT_PROPERTIES = {"web.host.conversion": {"web.idna.label_encoding", "web.idna.decoded_character_set"}}


def reviewed_frames(profile, scenario, selection, session):
    context = getattr(session, "source_review", None)
    if not context or scenario.get("constraints") or not getattr(session, "executable_operations_supported", False):
        return
    prefix = [KIND, profile["profile_id"], str(profile["revision"]), scenario["id"]]
    rows = [r for r in context["values"] if r["eligible"] and r["root"] == "build"
            and len(r["path"]) == 5 and r["path"][:4] == prefix]
    if not rows:
        return
    inventory = session.executable_scope() or {}
    counts = Counter(r["path"][-1] for r in rows)
    selectors = {b["id"]: b["selector"] for b in scenario["bindings"]}
    modules = {c["id"]: c["name"] for c in profile["components"]}
    for row in rows:
        subject = row["path"][-1]
        obj = selectors.get(subject, {})
        parent = selectors.get(obj.get("context"), {})
        if counts[subject] != 1 or obj.get("kind") != "domain_object" or parent.get("kind") != "symbol":
            continue
        value = json.loads(row["value_json"])
        if (not isinstance(value, dict) or value.get("assertion") != "jointly_admissible_at_call"
                or not selection.get("sha256") or value.get("profile_sha256") != selection["sha256"]
                or not inventory.get("elf_sha256") or value.get("elf_sha256") != inventory["elf_sha256"]
                or value.get("object_type") != obj["type"] or not isinstance(value.get("properties"), dict)):
            continue
        if not value["properties"] or not value["properties"].keys() <= INPUT_PROPERTIES.get(obj["type"], set()):
            continue
        module = modules[parent["component"]]
        if obj.get("component", parent["component"]) != parent["component"]:
            continue
        op = value.get("operation")
        if op not in [[module, parent["package"], name] for name in parent["names"]]:
            continue
        review, site = value.get("review"), value.get("site")
        if (not isinstance(review, str) or not review.strip() or
                sha256(review.encode("utf-8")).hexdigest() != value.get("review_sha256") or
                not isinstance(site, dict) or set(site) != set(SITE_FIELDS) or
                not isinstance(site["file"], str) or not site["file"] or
                any(type(site[k]) is not int or site[k] <= 0 for k in ("line", "column"))):
            continue
        path = Path(site["file"])
        if path.anchor or ".." in path.parts:
            continue
        owner = value.get("caller_module")
        base = session.runner.project
        if owner is not None:
            if (not isinstance(owner, dict) or set(owner) != {"path", "version"}
                    or not all(isinstance(v, str) and v for v in owner.values())):
                continue
            modules_found = [m for m in session.inventory["modules"] if m.get("Path") == owner["path"]]
            if (len(modules_found) != 1 or modules_found[0].get("Version") != owner["version"]
                    or modules_found[0].get("Replace") or modules_found[0].get("Main") or not modules_found[0].get("Dir")):
                continue
            base = Path(modules_found[0]["Dir"])
            owner = {**owner, "file": path.as_posix()}
        full_site = {**site, "file": str(base / path)}
        matches = [p for p in inventory.get("inline_calls", ()) if p["operation"] == op
                   and p.get("caller_module") == owner
                   and all(p["site"].get(k) == full_site[k] for k in SITE_FIELDS)]
        if len(matches) != 1:
            continue
        frame = f"source-review:{row['id']}"
        proof = {"kind": KIND, "frame": frame, "context_sha256": context["sha256"], "pointer": row["pointer"],
                 "provenance": row["provenance"], "review_sha256": value["review_sha256"], "site": full_site,
                 "operation_binding": obj["context"], "elf_sha256": inventory["elf_sha256"]}
        if owner is not None:
            proof["caller_module"] = owner
        yield frame, {subject: {"id": frame, "type": obj["type"], "properties": value["properties"]}}, proof


def linked_input_candidates(ledger, frames, logic):
    """Correlate only positive leaves. An input-class assertion has no exclusion coverage."""
    if not frames:
        return
    snapshot = ledger["snapshot_id"]
    facts = [f for f in ledger["facts"] if f["value"] == "TRUE" and f["snapshot_id"] == snapshot]
    for frame, objects, proof in frames:
        domain = [f for f in facts if f["handler"] == "domain.property"
                  and f["scope"].get("frame") == frame and f["scope"].get("binding") in objects
                  and f["scope"].get("proof") == proof]
        site = proof["site"]
        required_site = {"binding": proof["operation_binding"], **{k: site[k] for k in ("file", "sha256", "line", "column")}}
        calls = [f for f in facts if f["handler"] == "operation.present"
                 and f["scope"].get("site") == required_site]
        if not calls or not domain:
            continue
        packages = [f for f in facts if f["handler"] == "go.build.packages"
                    and f["scope"]["kind"] == "build_package_graph"]
        independent = {f["condition_id"]: "TRUE" for f in [*calls, *packages]}
        if (evaluate_logic(logic, independent) == "TRUE" or
                evaluate_logic(logic, {**independent, **{f["condition_id"]: "TRUE" for f in domain}}) != "TRUE"):
            continue
        supported = [*calls, *packages, *domain]
        request = calls[0]["request_id"] + "/" + frame
        ledger["joint_observations"].append({
            "request_id": request, "value": "TRUE", "kind": proof["kind"], "basis_ref": domain[0]["proof_ref"],
            "fact_ids": [f["fact_id"] for f in supported]})
        ledger.pop("joint_gap", None)
        yield {"candidate_id": request, "snapshot_id": snapshot, "joint_request_id": request,
               "joint_feasibility": "TRUE", "evidence_origin": proof["kind"],
               "joint_reason": ("A supplied source review attests joint admissibility of one input class at this linked call."
                                if proof["kind"] == KIND else
                                "An input on the verified entry path establishes these properties of one label at this linked call."),
               "facts": {f["condition_id"]: {k: f[k] for k in ("value", "request_id", "proof_ref", "fact_id")}
                         for f in supported}}


reviewed_candidates = linked_input_candidates
