"""Read a snapshot of JSON profile revisions and their explicit active index."""

from collections import defaultdict
from copy import deepcopy
import hashlib
import json
from pathlib import Path, PurePosixPath

from .decision_json import load_decision_document

from jsonschema import Draft202012Validator

from .advisory_ids import CVE, GHSA, GO, canonical_id, entry_id, finding_ids
from .coverage_scope import LIMITED_MODE
from .profile_validation import profile_keys, validate_profile
from .scenario_review_policy import REVIEW_PROTOCOL, validate_sufficiency_map
from .rejected_profile import DECISION_OWNER, POLICY_VERSION, is_rejected_profile


INDEX_SCHEMA = {
    "$schema": "https://json-schema.org/draft/2020-12/schema",
    "type": "object",
    "required": ["store_version", "active"],
    "additionalProperties": False,
    "properties": {
        "store_version": {"const": 1},
        "active": {
            "type": "array",
            "items": {
                "type": "object",
                "required": ["ecosystem", "component", "profile_id", "revision", "path"],
                "oneOf": [{"required": ["cve"]}, {"required": ["advisory_id"]}],
                "additionalProperties": False,
                "properties": {
                    "cve": {"type": "string", "pattern": f"^{CVE.pattern}$"},
                    "advisory_id": {"type": "string", "pattern": f"^(?:{GO.pattern}|{GHSA.pattern})$"},
                    "decision_sha256": {"type": "string", "pattern": "^[a-f0-9]{64}$"},
                    **{name: {"type": "string", "minLength": 1}
                       for name in ("ecosystem", "component", "profile_id", "path")},
                    "revision": {"type": "integer", "minimum": 1},
                },
            },
        },
    },
}

DECISION_SCHEMA = {
    "type": "object",
    "required": ["admission_version", "policy_version", "profile_sha256", "report_sha256",
                 "manifest_sha256", "recommendation", "profile_id", "revision", "profile_path",
                 "decision_path"],
    "properties": {
        "admission_version": {"type": "integer", "const": 1},
        "policy_version": {"type": "integer", "enum": [1, 2, 3, POLICY_VERSION]},
        "decision_owner": {"enum": ["verifier", DECISION_OWNER]},
        "review_protocol": {"const": REVIEW_PROTOCOL},
        "positive_sufficiency": {"type": "object"},
        **{key: {"type": "string", "pattern": "^[a-f0-9]{64}$"}
           for key in ("profile_sha256", "report_sha256", "manifest_sha256")},
        **{key: {"type": "string", "minLength": 1}
           for key in ("profile_id", "profile_path", "decision_path")},
        "revision": {"type": "integer", "minimum": 1},
        "recommendation": {"enum": ["eligible_partial", "eligible_complete"]},
    },
    "allOf": [{"if": {"properties": {"policy_version": {"const": POLICY_VERSION}}},
               "then": {"required": ["decision_owner", "rejection"],
                        "properties": {"decision_owner": {"const": DECISION_OWNER}}},
               "else": {"properties": {"decision_owner": {"const": "verifier"}}}},
              {"if": {"properties": {"policy_version": {"enum": [2, 3]}}},
               "then": {"required": ["decision_owner"]}},
              {"if": {"properties": {"policy_version": {"const": 3}}},
               "then": {"required": ["review_protocol", "positive_sufficiency"]},
               "else": {"not": {"anyOf": [{"required": ["review_protocol"]}, {"required": ["positive_sufficiency"]}]}}}],
}


def pointer(parts):
    return "".join("/" + str(part).replace("~", "~0").replace("/", "~1") for part in parts)


def reject_constant(value):
    raise ValueError(f"Недопустимое значение JSON: {value}")


def unique_object(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError(f"Повторное поле JSON: {key}")
        result[key] = value
    return result


def read_json(path, *, profile=False):
    data = path.read_bytes()
    # A stored revision may carry a UTF-8 signature. Its digest covers that signature too.
    doc = (load_decision_document(data.decode("utf-8-sig")) if profile else
           json.loads(data, parse_constant=reject_constant, object_pairs_hook=unique_object))
    return doc, hashlib.sha256(data).hexdigest()


def issue(path, code, message, location=""):
    return {"path": path, "code": code, "pointer": location, "message": message}


def revision_number(value):
    """Use JSON Schema integer semantics and one canonical key for revisions."""
    if type(value) not in (int, float) or value < 1:
        return None
    if isinstance(value, float) and not value.is_integer():
        return None
    return int(value)


def admitted_metadata_diagnostics(document, path):
    """Check only fields needed to locate an immutable, already reviewed revision.

    Conditions, formulas, coverage and source evidence belong to the verifier.
    This guard prevents malformed identity metadata from crashing the reader;
    it deliberately does not rerun profile schema or semantic validation.
    """
    if not isinstance(document, dict):
        return [issue(path, "invalid_profile_metadata", "Ожидается JSON-объект профиля")]
    errors = []
    for field in ("profile_id", "schema_version", "catalog_version"):
        if not isinstance(document.get(field), str) or not document[field]:
            errors.append(issue(path, "invalid_profile_metadata", "Ожидается непустая строка", "/" + field))
    if revision_number(document.get("revision")) is None:
        errors.append(issue(path, "invalid_profile_metadata", "Ожидается положительный целый номер редакции", "/revision"))
    vulnerability = document.get("vulnerability")
    identifier = vulnerability.get("id") if isinstance(vulnerability, dict) else None
    if not identifier or identifier != canonical_id(identifier):
        errors.append(issue(path, "invalid_profile_metadata", "Не указан идентификатор уязвимости", "/vulnerability/id"))
    if isinstance(vulnerability, dict):
        aliases = vulnerability.get("aliases", [])
        if not isinstance(aliases, list) or not all(isinstance(alias, str) and alias for alias in aliases):
            errors.append(issue(path, "invalid_profile_metadata", "Некорректный список алиасов уязвимости", "/vulnerability/aliases"))
    components = document.get("components")
    if not isinstance(components, list) or not components:
        errors.append(issue(path, "invalid_profile_metadata", "Не указан список компонентов", "/components"))
    else:
        for i, component in enumerate(components):
            if not isinstance(component, dict):
                errors.append(issue(path, "invalid_profile_metadata", "Ожидается объект компонента", f"/components/{i}"))
                continue
            for field in ("ecosystem", "name"):
                if not isinstance(component.get(field), str) or not component[field]:
                    errors.append(issue(path, "invalid_profile_metadata", "Ожидается непустая строка", f"/components/{i}/{field}"))
    return errors


def decision_diagnostics(path, relative, record, root):
    """Bind an admitted revision's already-read bytes to its persisted receipt.

    ``revisions/`` is the admit-owned namespace, including receipts published
    before this check existed. Deleting a receipt there cannot turn the revision
    into a manual profile. Manual profiles elsewhere need no receipt, but any
    existing sidecar is checked rather than silently ignored.
    """
    decision_path = path.with_suffix(".decision")
    rejected = is_rejected_profile(record["document"])
    coverage = record["document"].get("coverage")
    limited = isinstance(coverage, dict) and coverage.get("mode") == LIMITED_MODE
    required = PurePosixPath(relative).parts[0] == "revisions" or rejected or limited
    try:
        if decision_path.is_symlink() or (hasattr(decision_path, "is_junction") and decision_path.is_junction()):
            return [issue(decision_path.as_posix(), "invalid_admission_decision", "Решение допуска не должно быть ссылкой")]
        if not required and not decision_path.exists():
            return []
        if not decision_path.resolve().is_relative_to(root):
            return [issue(decision_path.as_posix(), "invalid_admission_decision", "Решение допуска находится вне хранилища")]
        decision, decision_hash = read_json(decision_path)
    except FileNotFoundError:
        return [issue(decision_path.as_posix(), "missing_admission_decision", "Для опубликованной редакции отсутствует решение допуска")]
    except (OSError, ValueError, RuntimeError, RecursionError) as exc:
        return [issue(decision_path.as_posix(), "invalid_admission_decision", str(exc))]
    errors = sorted(Draft202012Validator(DECISION_SCHEMA).iter_errors(decision),
                    key=lambda error: (pointer(error.absolute_path), error.message))
    if errors:
        return [issue(decision_path.as_posix(), "invalid_admission_decision", error.message,
                      pointer(error.absolute_path)) for error in errors]
    document = record["document"]
    expected = {"profile_id": document.get("profile_id"),
                "revision": revision_number(document.get("revision")),
                "profile_path": relative,
                "decision_path": PurePosixPath(relative).with_suffix(".decision").as_posix()}
    actual = {**decision, "revision": revision_number(decision["revision"])}
    diagnostics = [issue(decision_path.as_posix(), "admission_binding_mismatch",
                         f"Решение допуска не соответствует редакции: {key}", "/" + key)
                   for key, value in expected.items() if actual[key] != value]
    if limited and (decision["policy_version"] != 3 or decision["recommendation"] != "eligible_partial"):
        diagnostics.append(issue(decision_path.as_posix(), "invalid_admission_decision",
                                 "Для ограниченного охвата требуется решение независимого ревью",
                                 "/recommendation"))
    if rejected or decision["policy_version"] == POLICY_VERSION:
        if (not rejected or decision["policy_version"] != POLICY_VERSION
                or decision.get("rejection") != document.get("rejection")):
            diagnostics.append(issue(decision_path.as_posix(), "admission_binding_mismatch",
                                     "Решение допуска не подтверждает официальный отзыв CVE", "/rejection"))
        else:
            record["decision_sha256"] = decision_hash
    elif decision["policy_version"] == 3:
        try:
            record["positive_sufficiency"] = validate_sufficiency_map(decision, document)
            record["decision_sha256"] = decision_hash
        except ValueError as exc:
            diagnostics.append(issue(decision_path.as_posix(), "invalid_admission_decision", str(exc),
                                     "/positive_sufficiency"))
    if required and isinstance(expected["profile_id"], str) and expected["revision"] is not None:
        try:
            identifier = hashlib.sha256(expected['profile_id'].encode('utf-8')).hexdigest()
        except UnicodeEncodeError:
            diagnostics.append(issue(path.as_posix(), "invalid_profile_id",
                                     "profile_id содержит недопустимую для UTF-8 последовательность Unicode", "/profile_id"))
            identifier = None
        canonical = f"revisions/{identifier}/{expected['revision']}.json"
        if identifier is not None and relative != canonical:
            diagnostics.append(issue(path.as_posix(), "admission_binding_mismatch",
                                     "Путь опубликованной редакции не соответствует profile_id и revision"))
    if decision["profile_sha256"] != record["sha256"]:
        diagnostics.append(issue(decision_path.as_posix(), "admission_hash_mismatch",
                                 "SHA-256 прочитанного профиля не совпадает с решением допуска", "/profile_sha256"))
    return diagnostics


class ProfileStore:
    """Load once per prepare run; never choose a revision by its number or mtime."""

    def __init__(self, directory):
        self.directory = Path(directory)
        if not self.directory.is_dir():
            raise ValueError(f"Каталог профилей не найден: {self.directory}")
        index_path = self.directory / "index.json"
        try:
            self.index, self.index_sha256 = read_json(index_path)
        except (OSError, ValueError, RecursionError) as exc:
            raise ValueError(f"Не удалось загрузить индекс профилей {index_path}: {exc}") from exc
        errors = sorted(Draft202012Validator(INDEX_SCHEMA).iter_errors(self.index),
                        key=lambda error: (pointer(error.absolute_path), error.message))
        if errors:
            error = errors[0]
            raise ValueError(f"Некорректный индекс профилей {index_path}"
                             f"{pointer(error.absolute_path)}: {error.message}")

        self.records = {}
        self.active = defaultdict(list)
        self.keys_by_id = defaultdict(set)
        self.diagnostics = []
        root = self.directory.resolve()
        for path in sorted(self.directory.rglob("*.json"), key=lambda path: path.as_posix()):
            if path == index_path:
                continue
            relative = path.relative_to(self.directory).as_posix()
            record = {"path": path.as_posix(), "document": None, "sha256": None,
                      "revision": None, "diagnostics": []}
            self.records[relative] = record
            try:
                resolved = path.resolve()
            except (OSError, RuntimeError) as exc:
                record["diagnostics"].append(issue(record["path"], "profile_read_error", str(exc)))
                continue
            if not resolved.is_relative_to(root):
                record["diagnostics"].append(issue(record["path"], "outside_store", "Файл находится вне каталога профилей"))
                continue
            try:
                record["document"], record["sha256"] = read_json(path, profile=True)
                decision_path = path.with_suffix(".decision")
                admitted = (PurePosixPath(relative).parts[0] == "revisions"
                            or decision_path.exists() or decision_path.is_symlink())
                if admitted and not is_rejected_profile(record["document"]):
                    record["diagnostics"] = admitted_metadata_diagnostics(record["document"], record["path"])
                else:
                    # Manual profiles have no external review receipt to trust.
                    record["diagnostics"] = [dict(error, path=record["path"])
                                             for error in validate_profile(record["document"])]
            except (OSError, ValueError, RecursionError) as exc:
                record["diagnostics"].append(issue(record["path"], "profile_read_error", str(exc)))

            if isinstance(record["document"], dict) and record["sha256"] is not None:
                record["diagnostics"].extend(decision_diagnostics(path, relative, record, root))
                # Manual revisions need the same UTF-8 invariant. Never copy a
                # lone surrogate into a selected profile or a diagnostic string.
                profile_id = record["document"].get("profile_id")
                if isinstance(profile_id, str):
                    try:
                        profile_id.encode("utf-8")
                    except UnicodeEncodeError:
                        if not any(e["code"] == "invalid_profile_id" for e in record["diagnostics"]):
                            record["diagnostics"].append(issue(record["path"], "invalid_profile_id",
                                "profile_id содержит недопустимую для UTF-8 последовательность Unicode", "/profile_id"))

        revisions = defaultdict(list)
        for record in self.records.values():
            document = record["document"]
            if isinstance(document, dict):
                profile_id = document.get("profile_id")
                revision = record["revision"] = revision_number(document.get("revision"))
                if (isinstance(profile_id, str) and revision is not None
                        and not any(e["code"] == "invalid_profile_id" for e in record["diagnostics"])):
                    revisions[profile_id, revision].append(record)
        for (profile_id, revision), records in revisions.items():
            if len(records) > 1:
                for record in records:
                    record["diagnostics"].append(issue(
                        record["path"], "duplicate_revision",
                        f"Редакция {profile_id} #{revision} хранится в нескольких файлах", "/revision"))
        for record in self.records.values():
            self.diagnostics.extend(record["diagnostics"])

        for i, entry in enumerate(self.index["active"]):
            entry = {**entry, "revision": revision_number(entry["revision"])}
            key = (entry_id(entry), entry["ecosystem"], entry["component"])
            selected = {"entry": entry, "diagnostics": [], "record": None}
            self.active[key].append(selected)
            self.keys_by_id[key].add(key)
            location = f"/active/{i}"
            relative = PurePosixPath(entry["path"])
            if (relative.is_absolute() or "\\" in entry["path"] or ":" in entry["path"]
                    or ".." in relative.parts or relative.as_posix() != entry["path"]
                    or relative.suffix != ".json" or entry["path"] == "index.json"):
                selected["diagnostics"].append(issue(index_path.as_posix(), "invalid_profile_path",
                                                     "Ожидается относительный путь JSON внутри хранилища", location + "/path"))
            else:
                record = self.records.get(entry["path"])
                selected["record"] = record
                if record is None:
                    selected["diagnostics"].append(issue(
                        (self.directory / relative).as_posix(), "missing_revision", "Файл действующей редакции отсутствует"))
                elif record["diagnostics"]:
                    selected["diagnostics"].extend(record["diagnostics"])
                else:
                    document = record["document"]
                    if entry.get("decision_sha256") != record.get("decision_sha256"):
                        selected["diagnostics"].append(issue(index_path.as_posix(), "decision_hash_mismatch",
                                                             "SHA-256 решения о допуске расходится с активным индексом",
                                                             location + "/decision_sha256"))
                    if document["profile_id"] != entry["profile_id"] or record["revision"] != entry["revision"]:
                        selected["diagnostics"].append(issue(index_path.as_posix(), "revision_mismatch",
                                                             "Идентификатор или редакция не совпадают с файлом профиля", location))
                    if key not in profile_keys(document):
                        selected["diagnostics"].append(issue(index_path.as_posix(), "identity_mismatch",
                                                             "Идентификатор уязвимости или компонент индекса не совпадают с профилем", location))
                    if not selected["diagnostics"]:
                        aliases = document["vulnerability"].get("aliases")
                        for alias in finding_ids({"aliases": aliases}):
                            self.keys_by_id[alias, entry["ecosystem"], entry["component"]].add(key)
            for error in selected["diagnostics"]:
                if error not in self.diagnostics:
                    self.diagnostics.append(error)

        for key, entries in self.active.items():
            if len(entries) > 1:
                self.diagnostics.append(issue(index_path.as_posix(), "active_revision_conflict",
                                              "Несколько действующих записей для " + "/".join(key), "/active"))
        self.diagnostics.sort(key=lambda error: (error["path"], error["pointer"], error["code"], error["message"]))

    def match(self, finding):
        codes = {error.get("code") for error in finding.get("diagnostics", [])}
        conflicts = sorted(codes & {"ambiguous_cve", "ambiguous_ref", "conflicting_name"})
        if conflicts:
            return {"status": "conflicting_identity", "reason": "Противоречивая идентификация находки: " + ", ".join(conflicts)}
        identifiers = finding_ids(finding)
        missing = [] if identifiers else ["advisory_id"]
        missing.extend(name for name in ("ecosystem", "component_name")
                       if not isinstance(finding.get(name), str) or not finding[name].strip())
        if missing:
            return {"status": "incomplete_identity", "reason": "Не установлены: " + ", ".join(missing)}
        keys = set()
        for identifier in identifiers:
            keys.update(self.keys_by_id.get((identifier, finding["ecosystem"], finding["component_name"]), ()))
        if not keys:
            label = "CVE" if CVE.fullmatch(identifiers[0]) else "GO-ID/GHSA"
            return {"status": "not_found", "reason": f"Нет действующего профиля для точного сочетания {label}, экосистемы и имени компонента"}
        if len(keys) > 1:
            return {"status": "conflicting_identity", "reason": "Идентификаторы находки соответствуют разным активным профилям"}
        entries = self.active[keys.pop()]
        if len(entries) > 1:
            return {"status": "active_revision_conflict", "reason": "Для находки указано несколько действующих редакций",
                    "candidates": [{name: selected["entry"][name] for name in ("profile_id", "revision", "path")}
                                   for selected in entries]}
        selected = entries[0]
        if selected["diagnostics"]:
            return {"status": "invalid_revision", "reason": "Действующая редакция не прошла проверку хранилища",
                    "diagnostics": selected["diagnostics"]}
        record = selected["record"]
        document = record["document"]
        vulnerability = document["vulnerability"]
        if is_rejected_profile(document):
            primary = canonical_id(finding.get("vulnerability_id") or finding.get("cve"))
            if primary != vulnerability["id"]:
                return {"status": "not_found", "reason": "Отозванный CVE применим только к своему идентификатору"}
        profile_ids = finding_ids({"vulnerability_id": vulnerability["id"], "aliases": vulnerability.get("aliases")})
        for namespace in (CVE, GO, GHSA):
            reported = {value for value in identifiers if namespace.fullmatch(value)}
            registered = {value for value in profile_ids if namespace.fullmatch(value)}
            if reported and registered and reported.isdisjoint(registered):
                return {"status": "conflicting_identity", "reason": "Идентификаторы находки противоречат идентификаторам редакции"}
        return {"status": "selected", "reason": "Найдена явно указанная действующая редакция",
                "profile_id": document["profile_id"], "revision": record["revision"],
                **{name: document[name] for name in ("schema_version", "catalog_version")},
                **({"positive_sufficiency": deepcopy(record["positive_sufficiency"])} if "positive_sufficiency" in record else {}),
                **({"decision_sha256": record["decision_sha256"]} if "decision_sha256" in record else {}),
                "path": record["path"], "sha256": record["sha256"]}

    def attach(self, report):
        report["profile_store"] = {"path": self.directory.as_posix(), "index_sha256": self.index_sha256,
                                   "diagnostics": self.diagnostics}
        for finding in report["findings"]:
            finding["profile"] = self.match(finding)

    def selected_document(self, selection):
        """Return the already checked snapshot, never reread an active file."""
        if selection.get("status") != "selected":
            return None
        for record in self.records.values():
            if record["path"] == selection["path"] and record["sha256"] == selection["sha256"]:
                return record["document"]
        raise ValueError("Selected profile is not part of this store snapshot")
