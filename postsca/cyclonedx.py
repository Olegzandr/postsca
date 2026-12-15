"""CycloneDX 1.6 input adapter. All source locations are JSON Pointers."""

from collections import defaultdict
import re
from urllib.parse import unquote

from .advisory_ids import CVE, finding_ids

PURL = re.compile(
    r"pkg:(?P<kind>[A-Za-z][A-Za-z0-9.+-]*)/(?P<package>[^@?#\s]+)"
    r"(?:@(?P<version>[^?#\s]+))?(?:\?[^#\s]+)?(?:#[^\s]+)?"
)


def diagnostic(code, pointer, message):
    return {"code": code, "pointer": pointer, "message": message}


def string(value):
    return value if isinstance(value, str) and value.strip() else None


def array(obj, key, pointer):
    items = obj.get(key, [])
    if not isinstance(items, list):
        raise ValueError(f"{pointer}/{key}: ожидается массив")
    return items


def target_index(document, diagnostics):
    index = defaultdict(list)

    def visit(item, pointer, collection):
        if not isinstance(item, dict):
            diagnostics.append(diagnostic("invalid_target", pointer, "Ожидается объект"))
            return
        ref = string(item.get("bom-ref"))
        if ref is not None:
            index[ref].append((pointer, collection, item))
        children = item.get(collection, [])
        if not isinstance(children, list):
            diagnostics.append(diagnostic("invalid_children", f"{pointer}/{collection}", "Ожидается массив"))
            return
        for i, child in enumerate(children):
            visit(child, f"{pointer}/{collection}/{i}", collection)

    metadata = document.get("metadata", {})
    if not isinstance(metadata, dict):
        raise ValueError("/metadata: ожидается объект")
    if "component" in metadata:
        visit(metadata["component"], "/metadata/component", "components")
    for collection in ("components", "services"):
        for i, item in enumerate(array(document, collection, "")):
            visit(item, f"/{collection}/{i}", collection)
    return index


def identifiers(vulnerability, pointer, diagnostics):
    original = string(vulnerability.get("id"))
    if original is None:
        diagnostics.append(diagnostic("missing_id", pointer, "Отсутствует идентификатор уязвимости"))
    aliases = []
    refs = vulnerability.get("references", [])
    if not isinstance(refs, list):
        diagnostics.append(diagnostic("invalid_references", pointer + "/references", "Ожидается массив"))
        refs = []
    for i, ref in enumerate(refs):
        alias = string(ref.get("id")) if isinstance(ref, dict) else None
        if alias is None:
            diagnostics.append(diagnostic("missing_reference_id", f"{pointer}/references/{i}",
                                          "У внешней записи отсутствует ID"))
        elif alias != original and alias not in aliases:
            aliases.append(alias)
    supported = finding_ids({"vulnerability_id": original, "aliases": aliases})
    candidates = [value for value in supported if CVE.fullmatch(value)]
    if len(candidates) == 1:
        return original, candidates[0], aliases, None
    if candidates:
        diagnostics.append(diagnostic("ambiguous_cve", pointer, "Несколько CVE: " + ", ".join(candidates)))
    elif supported:
        return original, None, aliases, supported[0]
    else:
        diagnostics.append(diagnostic("missing_cve", pointer, "В ID и эквивалентных записях отсутствуют CVE, GO-ID и GHSA"))
    return original, None, aliases, None


def purl_identity(purl):
    # Read just the identity part. Qualifiers and subpath remain in the original PURL.
    match = PURL.fullmatch(purl)
    if not match or re.search(r"%(?![0-9a-fA-F]{2})", purl):
        raise ValueError("Некорректный PURL")
    package = unquote(match["package"], errors="strict")
    version = unquote(match["version"], errors="strict") if match["version"] else None
    return match["kind"].lower(), package, version


def component_fields(component, pointer, diagnostics):
    name = string(component.get("name"))
    group = string(component.get("group"))
    version = string(component.get("version"))
    purl = string(component.get("purl"))
    ecosystem = None
    if purl:
        try:
            kind, package, package_version = purl_identity(purl)
        except ValueError:
            diagnostics.append(diagnostic("invalid_purl", pointer + "/purl", "Не удалось разобрать PURL"))
        else:
            ecosystem = "Go" if kind == "golang" else kind
            qualified_name = name
            if group and name and not name.startswith(group + "/"):
                qualified_name = f"{group}/{name}"
            identity_matches = (
                (not name and not group) or qualified_name == package
                or (kind == "golang" and not group and name == package.rsplit("/", 1)[-1])
            )
            if not identity_matches:
                diagnostics.append(diagnostic("conflicting_name", pointer + "/purl",
                                              "Имя в PURL расходится с именем компонента"))
            elif kind == "golang":
                name = package
            if version and package_version and version != package_version:
                if kind != "golang" or version.removeprefix("v") != package_version.removeprefix("v"):
                    diagnostics.append(diagnostic("conflicting_version", pointer + "/purl",
                                                  "Версия в PURL расходится с версией компонента"))
            if identity_matches:
                version = version or package_version
    if not name or not version or not ecosystem:
        diagnostics.append(diagnostic("incomplete_component", pointer,
                                      "Недостаточно сведений об имени, версии или экосистеме компонента"))
    return {"component_name": name, "component_group": group, "version": version,
            "purl": purl, "ecosystem": ecosystem}


def findings_for(vulnerability, pointer, index):
    issues = []
    if not isinstance(vulnerability, dict):
        issues.append(diagnostic("invalid_vulnerability", pointer, "Ожидается объект уязвимости"))
        vulnerability = {}
    original, cve, aliases, advisory_id = identifiers(vulnerability, pointer, issues)
    affects = vulnerability.get("affects", [])
    if isinstance(affects, list) and affects:
        targets = [(f"{pointer}/affects/{i}", item) for i, item in enumerate(affects)]
    else:
        issues.append(diagnostic("missing_targets", pointer, "Список связей с компонентами отсутствует или некорректен"))
        targets = [(None, None)]

    for affect_pointer, item in targets:
        diagnostics = issues.copy()
        ref = string(item.get("ref")) if isinstance(item, dict) else None
        affected_versions = item.get("versions") if isinstance(item, dict) else None
        if affected_versions is not None and not isinstance(affected_versions, list):
            diagnostics.append(diagnostic("invalid_affected_versions", affect_pointer + "/versions",
                                          "Ожидается массив сведений о затронутых версиях"))
            affected_versions = None
        matches = index.get(ref, [])
        component_pointer = None
        fields = {"component_name": None, "component_group": None, "version": None,
                  "purl": None, "ecosystem": None}
        if len(matches) == 1:
            target_pointer, collection, component = matches[0]
            if collection == "components":
                component_pointer = target_pointer
                fields = component_fields(component, component_pointer, diagnostics)
            else:
                diagnostics.append(diagnostic("unsupported_service", target_pointer,
                                              "Ссылка указывает на сервис"))
        elif len(matches) > 1:
            issue = diagnostic("ambiguous_ref", affect_pointer + "/ref", "Несколько объектов с таким bom-ref")
            issue["candidates"] = [p for p, _, _ in matches]
            diagnostics.append(issue)
        elif ref is not None:
            diagnostics.append(diagnostic("unresolved_ref", affect_pointer + "/ref",
                                          "В отчёте отсутствует компонент с таким bom-ref"))
        elif affect_pointer is not None:
            diagnostics.append(diagnostic("missing_ref", affect_pointer, "В связи отсутствует ref"))

        yield {"vulnerability_id": original, "cve": cve, "aliases": aliases,
               **({"advisory_id": advisory_id} if advisory_id else {}), **fields,
               "affected_ref": ref, "affected_versions": affected_versions,
               "source_refs": {"vulnerability": pointer, "affect": affect_pointer,
                               "component": component_pointer},
               "diagnostics": diagnostics}


def normalize(document, source):
    if not isinstance(document, dict) or document.get("bomFormat") != "CycloneDX":
        raise ValueError('Ожидается JSON-объект с bomFormat="CycloneDX"')
    if document.get("specVersion") != "1.6":
        raise ValueError(f"Требуется CycloneDX 1.6, получено specVersion={document.get('specVersion')!r}")

    diagnostics = []
    index = target_index(document, diagnostics)
    findings = []
    for i, vulnerability in enumerate(array(document, "vulnerabilities", "")):
        findings.extend(findings_for(vulnerability, f"/vulnerabilities/{i}", index))
    return {"source": {**source, "spec_version": document["specVersion"]},
            "scan_status": "unknown",
            "findings_state": "reported" if findings else "none_reported",
            "findings": findings, "diagnostics": diagnostics}
