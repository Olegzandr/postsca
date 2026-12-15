"""Bind a reviewed list of alternative entry points to one typed Go build."""
import base64
from copy import deepcopy
import hashlib
from pathlib import Path
from zipfile import BadZipFile, ZipFile


def guarded_groups(node, pointer):
    if not isinstance(node, dict):
        return
    if "any" in node and "exclusion_coverage" in node:
        yield pointer, node
    for op in ("all", "any"):
        if isinstance(node.get(op), list):
            for i, child in enumerate(node[op]):
                yield from guarded_groups(child, f"{pointer}/{op}/{i}")
    if "not" in node:
        yield from guarded_groups(node["not"], pointer + "/not")


def logic_for_build(logic, pointer, receipts):
    """Only a checked group regains ordinary closed-list disjunction semantics."""
    closed = {r["logic_pointer"] for r in receipts if r["status"] == "complete"}
    if not closed:
        return logic
    result = deepcopy(logic)
    for path, node in guarded_groups(result, pointer):
        if path in closed:
            del node["exclusion_coverage"]
    return result


def _archive_digests(module, expected):
    # Go dirhash.HashZip hashes sorted archive names and their SHA-256 values.
    # Bind the bytes parsed by packages.Load to this archive, independently of
    # subsequent reads from the unpacked module directory.
    prefix = f"{module['Path']}@{module['Version']}/"
    digests = {}
    checksum = hashlib.sha256()
    with ZipFile(Path(module["GoMod"]).with_suffix(".zip")) as archive:
        for name in sorted(archive.namelist()):
            relative = name.removeprefix(prefix)
            if relative == name or relative in digests or "\n" in name:
                raise ValueError("Ambiguous Go module archive member")
            with archive.open(name) as stream:
                digest = hashlib.file_digest(stream, "sha256").hexdigest()
            digests[relative] = digest
            checksum.update(f"{digest}  {name}\n".encode())
    if "h1:" + base64.b64encode(checksum.digest()).decode() != expected:
        raise ValueError("The Go module archive checksum differs from the reviewed release")
    return digests


def _check_group(guard, module_name, scenario, rows, ledger, session, receipt):
    selected = [m for m in session.runner.modules if m["Path"] == module_name]
    loaded = [m for m in session.inventory["modules"] if m["Path"] == module_name]
    if (len(selected) != 1 or len(loaded) != 1 or any(m.get("Replace") or m.get("Main")
            or m.get("Version") != guard["version"] for m in selected + loaded)
            or not selected[0].get("Dir") or selected[0]["Dir"] != loaded[0].get("Dir")
            or selected[0].get("Sum") != guard["go_sum"] or not selected[0].get("GoMod")):
        actual = ", ".join(m.get("Version") or "unknown" for m in selected) or "unresolved"
        return f"Selected {module_name} {actual}; the exact unmodified reviewed release {guard['version']} and checksum are required"
    graph = session.runner.build_package_graph
    scope = session.operation_scope
    roots = set(scope["initial_packages"])
    receipt["package_graph_ref"] = graph["command_ref"]
    if (graph.get("error") or not roots or scope["outside_executable_builds"] or scope["opaque_initial_packages"]
            or graph["roots"] != roots or set(graph["packages"]) != roots.union(scope["outside_initial_packages"])):
        return graph.get("error") or "The root executable and complete package graph do not match the typed snapshot"

    # Only correlated, build-wide facts actually usable by the engine qualify.
    proofs = {f["request_id"]: f["proof_ref"] for f in ledger["facts"]
              if f["scope"]["kind"] == "all_applicable_calls" and not f["scope"].get("instance_ref")
              and f["snapshot_id"] == session.snapshot_id and f["value"] in ("TRUE", "FALSE")}
    receipts = receipt["entry_point_receipts"]
    bindings = {b["id"]: b["selector"] for b in scenario["bindings"]}
    directory = Path(selected[0]["Dir"])
    try:
        digests = _archive_digests(selected[0], guard["go_sum"])
        package_entries = {c["id"]: c["parameters"]["expected"]["literal"] for c in scenario.get("conditions", []) if c["kind"] == "environment"
                           and c["parameters"].get("feature") == "go.build.packages"
                           and c["parameters"].get("operator") == "contains_any" and c["support"]["basis"] != "hypothesis"}
        for row in rows:
            cid = row.get("condition_id")
            if cid not in guard["entry_points"] or cid not in package_entries:
                continue
            checked = row.get("inspected_scope", {})
            if (row.get("selected_handler") != "go.build.packages" or row["value"] != "FALSE"
                    or checked.get("complete") is not True or checked.get("snapshot_id") != session.snapshot_id
                    or checked.get("component_modules") != [module_name] or checked.get("matched_packages") != []
                    or checked.get("requested_packages") != package_entries[cid]
                    or any(graph["packages"].get(pkg) == module_name for pkg in package_entries[cid])):
                continue
            proof = session.executable_scope() or {}
            members = proof.get("compiled_package_members")
            if not isinstance(members, dict):
                continue
            for pkg, mod in graph["packages"].items():
                if mod != module_name:
                    continue
                item = members.get(pkg, [])
                if not isinstance(item, list) or len(item) < 2 or not all(isinstance(s, str) for s in item):
                    return "Missing compiled sources for " + pkg
                signature, *names = item
                expected_dir = pkg[len(module_name):].strip("/")
                if (len(set(names)) != len(names) or any(n not in digests or n.rpartition("/")[0] != expected_dir for n in names)
                        or hashlib.sha256("".join(f"{n.rpartition('/')[2]} {digests[n]}\n" for n in sorted(names)).encode()).hexdigest() != signature):
                    return "Compiled package content differs from audited release: " + pkg
            receipts[cid] = graph["command_ref"]
        for row in rows:
            binding = row.get("operation_binding")
            proof = row["basis"].get("call_coverage")
            if (binding not in guard["entry_points"] or not proof or row["request_id"] not in proofs
                    or row.get("inspected_scope", {}).get("covers_typed_build") is not True):
                continue
            selector = bindings[binding]
            if (proof["module"] != module_name or proof["package"] != selector["package"]
                    or [proof["symbol"]] != selector["names"] or proof["calls_complete"] is not True
                    or proof["states_complete"] is not True):
                continue
            owner_files = [row["basis"]["evidence"][i] for i in proof["scope_evidence"]
                           if row["basis"]["evidence"][i]["function"] == proof["package"] + ".<source-scope>"]
            if proof["package"] in graph["packages"]:
                if graph["packages"][proof["package"]] != module_name or not owner_files:
                    return "The loaded declaring package lacks reviewed source coverage"
                for point in owner_files:
                    name = Path(point["file"]).relative_to(directory).as_posix()
                    if digests.get(name) != point["sha256"]:
                        return f"The parsed file {name} differs from the reviewed Go release"
            elif row["basis"]["code"] != "declaring_package_absent":
                continue
            receipts[binding] = proofs[row["request_id"]]
        # A retained call site in dead source is compatible with a linked
        # absence. Only execution/reachability can use this proof.
        if (set(receipts) != set(guard["entry_points"]) and getattr(session, "executable_operations_supported", False)
                and not any(getattr(session, key, None) for key in ("trace_info", "control_info", "context_info", "observation_errors"))):
            proof = session.executable_scope() or {}
            missing = {tuple(op) for op in proof.get("absent_operations", [])}
            params = {c["id"]: c["parameters"] for c in scenario["conditions"]
                      if c["kind"] == "operation" and c["support"]["basis"] != "hypothesis"}
            for row in rows:
                leaf = params.get(row["condition_id"], {})
                binding = leaf.get("subject")
                if (binding not in guard["entry_points"] or binding in receipts or row["value"] == "TRUE"
                        or leaf.get("state") not in {"reachable", "executed"}):
                    continue
                selector = bindings[binding]
                pkg = selector["package"]
                members = proof.get("operation_package_files", {}).get(pkg, {})
                if ((module_name, pkg, selector["names"][0]) not in missing or graph["packages"].get(pkg) != module_name
                        or not isinstance(members, dict) or not members
                        or not all(name in digests and digests[name] == digest for name, digest in members.items())):
                    continue
                index = session.runner.commands.index(session.record)
                receipts[binding] = f"/analysis/commands/{index}/executable_scope/proof"
    except (OSError, ValueError, BadZipFile, EOFError, RuntimeError) as exc:
        return f"Could not match parsed package sources to the reviewed release: {exc}"
    missing = [b for b in guard["entry_points"] if b not in receipts]
    if missing:
        return "Missing complete call and state inventory in this build for: " + ", ".join(missing)
    return None


def build_coverage_receipts(profile, scenario, pointer, rows, ledger, session):
    receipts = []
    for path, node in guarded_groups(scenario["logic"], pointer + "/logic"):
        guard = node["exclusion_coverage"]
        module = next(c["name"] for c in profile["components"] if c["id"] == guard["component"])
        item = {"logic_pointer": path, "snapshot_id": session.snapshot_id, "module": module,
                "version": guard["version"], "go_sum": guard["go_sum"], "entry_point_receipts": {}}
        reason = _check_group(guard, module, scenario, rows, ledger, session, item)
        item.update(status="unverified" if reason else "complete", reason=reason or
                    "The selected Go release, parsed sources and call/state inventories cover the reviewed entry points")
        receipts.append(item)
    return receipts


def html_parser_entries(guard, scenario):
    bindings = {b["id"]: b["selector"] for b in scenario["bindings"]}
    names = set()
    for entry in guard["entry_points"]:
        op = bindings.get(entry, {})
        if (op.get("kind") != "symbol" or op.get("component") != guard["component"]
                or op.get("package") != "golang.org/x/net/html" or len(op["names"]) != 1):
            return False
        names.add(op["names"][0])
    return names == {"Parse", "ParseFragment", "ParseWithOptions", "ParseFragmentWithOptions"}
