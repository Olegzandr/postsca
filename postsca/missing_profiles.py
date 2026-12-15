"""Resolve Go advisory aliases and generate once per missing advisory/module pair."""
from collections import defaultdict

from . import go_profile_generation
from .advisory_ids import CVE, canonical_id, entry_id
from .decision_json import load_decision_document
from .profile_store import ProfileStore


def _groups(report, store):
    # Each connected set belongs to one exact module path; versions do not split a profile.
    links = defaultdict(set)
    members = defaultdict(list)
    registered = {}

    def connect(component, identifiers):
        names = sorted({s.strip().upper() for s in identifiers if isinstance(s, str) and s.strip()})
        if not names:
            return None
        first = (component, names[0])
        for name in names[1:]:
            other = (component, name)
            links[first].add(other)
            links[other].add(first)
        return first

    for i, finding in enumerate(report["findings"]):
        component = finding["component_name"]
        if (finding["ecosystem"] != "Go" or not component
                or finding["profile"]["status"] == "conflicting_identity"):
            continue
        key = connect(component, [finding["vulnerability_id"], finding["cve"], *finding["aliases"]])
        if key:
            members[key].append(i)

    components = {key[0] for key in members}
    for entry in store.index["active"]:
        if entry["ecosystem"] == "Go" and entry["component"] in components:
            primary = entry_id(entry)
            registered[entry["component"], primary.upper()] = primary
            selection = store.match({"component_name": entry["component"], "ecosystem": "Go", "vulnerability_id": primary})
            document = store.selected_document(selection)
            if document:
                aliases = document["vulnerability"].get("aliases", [])
                if isinstance(aliases, list):
                    connect(entry["component"], [primary, *aliases])

    seen = set()
    for key in members:
        if key in seen:
            continue
        stack, identifiers, indices = [key], [], []
        while stack:
            current = stack.pop()
            if current not in seen:
                seen.add(current)
                identifiers.append(current[1])
                indices.extend(members.get(current, ()))
                stack.extend(links[current])
        known = {registered[key[0], name] for name in identifiers if (key[0], name) in registered}
        yield key[0], sorted(identifiers), sorted(indices), known


def _resolve(component, identifiers, source_package, known):
    reported_cves = {name for name in identifiers if CVE.fullmatch(name)}
    if len(known) == 1 and len(reported_cves) <= 1:
        registered, = known
        if not CVE.fullmatch(registered) or not reported_cves or registered in reported_cves:
            return registered
    resolved = known | reported_cves
    if not resolved:
        for name in identifiers:
            if canonical_id(name):
                resolved.update(go_profile_generation.resolve_cve_aliases(name, component, source_package=source_package))
    if len(resolved) > 1:
        raise ValueError("Алиасы находки соответствуют разным уязвимостям: " + ", ".join(sorted(resolved)))
    if not resolved:
        raise ValueError("Не установлен идентификатор уязвимости: " + ", ".join(identifiers))
    identifier, = resolved
    if not canonical_id(identifier):
        raise ValueError(f"Некорректный идентификатор при разрешении алиаса: {identifier}")
    return canonical_id(identifier)


def _draft_target(raw):
    profile = load_decision_document(raw.decode("utf-8-sig"))
    if isinstance(profile, dict):
        vulnerability = profile.get("vulnerability")
        identifier = vulnerability.get("id") if isinstance(vulnerability, dict) else None
        components = profile.get("components")
        if (isinstance(identifier, str) and canonical_id(identifier) == identifier
                and isinstance(components, list) and len(components) == 1 and isinstance(components[0], dict)):
            component = components[0].get("name")
            if components[0].get("ecosystem") == "Go" and isinstance(component, str) and component.strip():
                return identifier, component
    raise ValueError("Исправленный профиль должен указывать один CVE, GO-ID или GHSA и один точный Go-компонент")


def generate_missing(report, store, *, work, source_package=None, model=None, draft=None, draft_report=None):
    """Use the checked store snapshot first. Refresh it after registration for this analyze run."""
    draft_target = _draft_target(draft) if draft is not None else None
    if draft_report is not None and draft_target is None:
        raise ValueError("Предъявите профиль вместе с исходным отчётом генерации")
    results, pairs = [], {}
    report["profile_generation"] = {"pairs": results}
    for component, identifiers, indices, known in _groups(report, store):
        try:
            identifier = _resolve(component, identifiers, source_package, known)
        except (ValueError, OSError, RuntimeError) as exc:
            results.append({"component": component, "finding_indices": indices, "cve": None,
                            "aliases": identifiers, "status": "unresolved_identity", "reason": str(exc)})
            continue
        identity = {"cve": identifier} if CVE.fullmatch(identifier) else {"advisory_id": identifier, "cve": None}
        row = pairs.setdefault((identifier, component), {**identity, "component": component, "aliases": [],
                                                         "finding_indices": []})
        row["aliases"].extend(a for a in identifiers if a.casefold() != identifier.casefold())
        row["finding_indices"].extend(indices)
        for i in indices:
            finding = report["findings"][i]
            if CVE.fullmatch(identifier):
                finding["cve"] = identifier
            else:
                finding["advisory_id"] = identifier
    if draft_target is not None and draft_target not in pairs:
        raise ValueError("В SCA-отчёте нет однозначной пары из исправленного профиля: " + " / ".join(draft_target))
    attempted = []
    for (identifier, component), row in pairs.items():
        results.append(row)
        row["aliases"] = sorted(set(row["aliases"]))
        row["finding_indices"].sort()
        selection = store.match(report["findings"][row["finding_indices"][0]])
        if selection["status"] != "not_found":
            row.update(status=selection["status"], reason=selection["reason"])
            if (identifier, component) == draft_target:
                row["draft_submitted"] = False
            continue
        submitted = {"draft": draft} if (identifier, component) == draft_target else {}
        if submitted and draft_report is not None:
            submitted["draft_report"] = draft_report
        attempted.append(row)
        try:
            outcome = go_profile_generation.generate_missing_pair(
                cve=identifier, component=component, aliases=row["aliases"], profiles=store.directory,
                work=work, source_package=source_package, model=model, **submitted)
            row.update(outcome)
        except (ValueError, OSError, RuntimeError) as exc:
            row.update(status="draft_only", reason=str(exc))

    # A receipt can fail after the atomic registry commit. The snapshot is authoritative.
    if attempted:
        store = ProfileStore(store.directory)
    store.attach(report)
    for row in attempted:
        actual = report["findings"][row["finding_indices"][0]]["profile"]
        if (row["status"] == "admitted") != (actual["status"] == "selected"):
            row["attempt_status"], row["attempt_reason"] = row["status"], row["reason"]
            row.update(status=actual["status"], reason=actual["reason"])
    for row in results:
        for i in row["finding_indices"]:
            selection = report["findings"][i]["profile"]
            if row["status"] in ("draft_only", "unresolved_identity") and selection["status"] in (
                    "not_found", "incomplete_identity"):
                selection.update(status=row["status"], reason=row["reason"])
    return store
