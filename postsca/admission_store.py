"""Publish validated profile bytes, then atomically change the active index.

Admission receipts use the .decision extension so ProfileStore does not mistake
them for profile revisions. The lock serializes cooperating admit processes;
readers continue to use the old complete index until the final replace.
"""
from __future__ import annotations

import hashlib
import json
import os
from pathlib import Path
from tempfile import NamedTemporaryFile

from .advisory_ids import CVE, canonical_id, entry_id
from .profile_store import ProfileStore, read_json, revision_number
from .domain_predicates import has_legacy_go_assertion
from .decision_json import load_decision_document
from .profile_validation import profile_keys
from .scenario_review_policy import validate_sufficiency_map
from .rejected_profile import DECISION_OWNER, POLICY_VERSION, is_rejected_profile


class AdmissionStoreError(ValueError):
    pass


def _json_bytes(value):
    return (json.dumps(value, ensure_ascii=False, indent=2, allow_nan=False) + "\n").encode("utf-8")


def _sha(data):
    return hashlib.sha256(data).hexdigest()


def _not_link(path):
    if path.is_symlink() or (hasattr(path, "is_junction") and path.is_junction()):
        raise AdmissionStoreError(f"Символьные ссылки и junction не разрешены в хранилище: {path}")


def _safe_path(path):
    # Inspect ancestors before resolving so an apparently internal path cannot
    # silently redirect writes to a different tree (including a self-link).
    for candidate in (path, *path.parents):
        _not_link(candidate)
    return path.resolve()


def _inspect_tree(root):
    pending = [root]
    while pending:
        for child in pending.pop().iterdir():
            _not_link(child)
            if child.is_dir():
                pending.append(child)


def _temporary(path, data):
    name = None
    try:
        with NamedTemporaryFile(mode="wb", dir=path.parent, prefix=".admit-", suffix=".tmp", delete=False) as stream:
            name = Path(stream.name)
            stream.write(data)
            stream.flush()
            os.fsync(stream.fileno())
        return name
    except BaseException:
        if name is not None:
            name.unlink(missing_ok=True)
        raise


def _publish_new(path, data):
    """Atomic no-clobber publication on the local store filesystem."""
    temporary = _temporary(path, data)
    try:
        # Windows rename refuses an existing destination. On POSIX rename would
        # clobber it, so use atomic link creation there instead.
        if os.name == "nt":
            os.rename(temporary, path)
        else:
            os.link(temporary, path)
    finally:
        temporary.unlink(missing_ok=True)


def _sync_directory(directory):
    # Windows does not offer a directory descriptor usable by os.fsync. File
    # contents are fsynced on both platforms; sync directory entries where supported.
    if os.name == "nt":
        return
    try:
        fd = os.open(directory, os.O_RDONLY)
        try:
            os.fsync(fd)
        finally:
            os.close(fd)
    except OSError:
        pass


def _result(receipt, directory, *, existing, active):
    result = dict(receipt)
    result["registration"] = {
        "status": "existing" if existing else "registered",
        "store": directory.as_posix(), "path": receipt["profile_path"],
        "decision_path": receipt["decision_path"], "active": active,
    }
    return result


def register_admission(directory: Path, validated: dict, *, only_if_missing=False) -> dict:
    """Register one admitted immutable revision; reject conflicts without changes.

``validated`` comes from admission_validation.validate_admission. Reusing the
same profile/revision with another report or source manifest is a conflict.
An already registered historical revision is returned without reactivating it.
"""
    raw = validated["profile_bytes"]
    document = validated["profile_document"]
    if not isinstance(raw, bytes) or _sha(raw) != validated["profile_sha256"]:
        raise AdmissionStoreError("SHA-256 проверенных байтов профиля не совпадает")
    parsed = load_decision_document(raw)
    if parsed != document:
        raise AdmissionStoreError("Проверенные байты не соответствуют документу профиля")
    if validated.get("recommendation") not in {"eligible_partial", "eligible_complete"}:
        raise AdmissionStoreError("Решение не разрешает регистрацию редакции")
    scoped = validated.get("policy_version") == 3
    rejected = is_rejected_profile(document)
    if rejected != (validated.get("policy_version") == POLICY_VERSION) or (rejected and (
            validated.get("decision_owner") != DECISION_OWNER or validated.get("rejection") != document.get("rejection"))):
        raise AdmissionStoreError("Решение о допуске не подтверждает официальный отзыв CVE")
    if scoped:
        if validated.get("decision_owner") != "verifier":
            raise AdmissionStoreError("Отсутствует решение независимого рецензента")
        validate_sufficiency_map(validated, document)
    elif "positive_sufficiency" in validated or "review_protocol" in validated:
        raise AdmissionStoreError("Решение о достаточности требует policy_version=3")
    existing_only = validated.get("existing_receipt_only") is True
    for name in ("report_sha256", "manifest_sha256"):
        value = validated.get(name)
        if not isinstance(value, str) or len(value) != 64 or any(c not in "0123456789abcdef" for c in value):
            raise AdmissionStoreError(f"Некорректная контрольная сумма {name}")
    # Only the fields needed to address the file and index are checked here.
    # The independent reviewer has already decided whether its content is usable.
    try:
        revision = revision_number(document["revision"])
        profile_id = document["profile_id"]
        if revision is None or not isinstance(profile_id, str) or not profile_id:
            raise ValueError("ожидаются profile_id и положительный номер редакции")
        identifier = _sha(profile_id.encode("utf-8"))
        keys = set(profile_keys(document))
        if not keys or any(not advisory or canonical_id(advisory) != advisory
                           or (not CVE.fullmatch(advisory) and document["schema_version"] not in {"0.4.1", "0.4.2", "0.4.3", "0.4.4", "0.4.5", "0.4.6", "0.4.7", "0.4.8", "0.4.9", "0.4.10", "0.4.11", "0.4.12", "0.4.13", "0.4.14", "0.4.15", "0.4.16", "0.4.17", "0.4.20", "0.4.21", "0.4.22", "0.4.23", "0.4.24", "0.4.25"})
                           or not isinstance(ecosystem, str) or not ecosystem
                           or not isinstance(component, str) or not component
                           for advisory, ecosystem, component in keys):
            raise ValueError("ожидаются поддерживаемый идентификатор уязвимости, экосистема и точное имя компонента")
    except (KeyError, TypeError, ValueError, UnicodeError) as exc:
        raise AdmissionStoreError(f"Невозможно сформировать индекс редакции: {exc}") from exc
    if len(keys) != len(document["components"]):
        raise AdmissionStoreError("Профиль содержит повторные идентичности компонентов")
    if only_if_missing and len(keys) != 1:
        raise AdmissionStoreError("Формирование недостающего профиля ожидает ровно один компонент")
    relative = f"revisions/{identifier}/{revision}.json"
    decision_relative = f"revisions/{identifier}/{revision}.decision"
    receipt = {"admission_version": 1,
               **{key: value for key, value in validated.items()
                  if key not in {"profile_bytes", "profile_document", "existing_receipt_only"}},
               "profile_id": profile_id, "revision": revision,
               "profile_path": relative, "decision_path": decision_relative}
    receipt_bytes = _json_bytes(receipt)  # Serialization must succeed before touching the store.

    directory = _safe_path(Path(directory).absolute())
    if existing_only and not (directory / "index.json").is_file():
        raise AdmissionStoreError("Отсутствует обязательная оценка достаточности для нового допуска редакции")
    directory.mkdir(parents=True, exist_ok=True)
    _safe_path(directory)
    if not directory.is_dir():
        raise AdmissionStoreError(f"Каталог хранилища отсутствует: {directory}")
    lock = directory / ".admission.lock"
    try:
        lock_fd = os.open(lock, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
    except FileExistsError as exc:
        raise AdmissionStoreError(f"Хранилище занято другим допуском (или остался lock): {lock}") from exc
    created = []
    created_directories = []
    index_tmp = None
    committed = False
    try:
        os.close(lock_fd)
        _inspect_tree(directory)
        index_path = directory / "index.json"
        if index_path.exists():
            index_before = index_path.read_bytes()
            store = ProfileStore(directory)
            index = store.index
            diagnostics = store.diagnostics
            if only_if_missing and not existing_only:
                # Unrelated archived diagnostics belong to their own findings.
                # The index schema itself was checked when loading the store.
                diagnostics = [issue for path, row in store.records.items()
                               if path.startswith(f"revisions/{identifier}/") or
                               isinstance(row["document"], dict) and row["document"].get("profile_id") == profile_id
                               for issue in row["diagnostics"]]
                (advisory, ecosystem, component), = keys
                selected = store.match({"vulnerability_id": advisory, "ecosystem": ecosystem,
                                        "component_name": component, "aliases": document["vulnerability"].get("aliases")})
                status = selected["status"]
                if status == "selected" and not diagnostics:
                    # Another generator may have admitted the same advisory under an alias.
                    return {"profile_id": selected["profile_id"], "revision": selected["revision"],
                            "registration": {"status": "already_active", "active": True,
                                             "path": Path(selected["path"]).relative_to(directory).as_posix(),
                                             "store": directory.as_posix()}}
                if status == "invalid_revision":
                    diagnostics.extend(selected["diagnostics"])
                elif status not in {"not_found", "selected"}:
                    raise AdmissionStoreError(selected["reason"])
            if diagnostics:
                raise AdmissionStoreError("Хранилище не прошло проверку: " + json.dumps(diagnostics, ensure_ascii=False))
            same_revision = [r for r in store.records.values()
                             if isinstance(r["document"], dict) and r["document"].get("profile_id") == profile_id
                             and r["revision"] == revision]
        else:
            if any(child != lock for child in directory.iterdir()):
                raise AdmissionStoreError("Непустое хранилище без index.json нельзя инициализировать")
            index_before = None
            index = {"store_version": 1, "active": []}
            same_revision = []
        if same_revision:
            record = same_revision[0]
            stored_path = Path(record["path"])
            stored_relative = stored_path.relative_to(directory).as_posix()
            stored_decision = stored_path.with_suffix(".decision")
            if record["sha256"] != validated["profile_sha256"] or stored_path.read_bytes() != raw:
                raise AdmissionStoreError("Конфликт: эта редакция уже содержит другие байты профиля")
            if not stored_decision.is_file():
                raise AdmissionStoreError("Конфликт: существующая редакция не имеет решения допуска")
            old_receipt, _ = read_json(stored_decision)
            expected = {**receipt, "profile_path": stored_relative,
                        "decision_path": stored_decision.relative_to(directory).as_posix()}
            # A repeat must also reuse receipts written by the earlier program
            # policy. Provenance summaries/receipt version may differ; the same
            # checked bytes, review and final decision still identify this record.
            identity = ("profile_id", "revision", "profile_path", "decision_path",
                        "profile_sha256", "report_sha256", "manifest_sha256", "recommendation")
            if any(old_receipt.get(key) != expected[key] for key in identity):
                raise AdmissionStoreError("Конфликт: для этой редакции сохранён другой отчёт или решение допуска")
            if scoped or old_receipt["policy_version"] == 3:
                if any(old_receipt.get(k) != expected.get(k)
                       for k in ("policy_version", "review_protocol", "positive_sufficiency")):
                    raise AdmissionStoreError("Конфликт решения о достаточности сценариев")
            active = all(any((entry_id(e), e["ecosystem"], e["component"]) == key
                             and e["profile_id"] == profile_id and revision_number(e["revision"]) == revision
                             and e["path"] == stored_relative for e in index["active"]) for key in keys)
            return _result(old_receipt, directory, existing=True, active=active)

        if existing_only:
            raise AdmissionStoreError("Отсутствует обязательная оценка достаточности для нового допуска редакции")
        if has_legacy_go_assertion(document):
            raise AdmissionStoreError("Новая редакция Go-профиля содержит source_stated; требуется типизированное условие")
        target = directory / relative
        decision_path = directory / decision_relative
        for parent in (directory / "revisions", target.parent):
            if not parent.exists():
                parent.mkdir()
                created_directories.append(parent)
        _safe_path(target)
        _safe_path(decision_path)
        if target.exists() or decision_path.exists():
            raise AdmissionStoreError("Конфликт: путь редакции или решения уже существует")
        active = [entry for entry in index["active"]
                  if (entry_id(entry), entry["ecosystem"], entry["component"]) not in keys]
        for advisory, ecosystem, component in sorted(keys):
            identity_field = "cve" if CVE.fullmatch(advisory) else "advisory_id"
            active.append({identity_field: advisory, "ecosystem": ecosystem, "component": component,
                           "profile_id": profile_id, "revision": revision, "path": relative,
                           **({"decision_sha256": _sha(receipt_bytes)} if scoped or rejected else {})})
        new_index = _json_bytes({"store_version": 1, "active": active})
        _publish_new(target, raw)
        created.append(target)
        _publish_new(decision_path, receipt_bytes)
        created.append(decision_path)
        _sync_directory(target.parent)
        index_tmp = _temporary(index_path, new_index)
        # Detect a non-cooperating index edit before the final publication.
        _safe_path(index_path)
        if (index_path.read_bytes() if index_path.exists() else None) != index_before:
            raise AdmissionStoreError("Индекс изменился во время допуска; регистрация отменена")
        result = _result(receipt, directory, existing=False, active=True)
        os.replace(index_tmp, index_path)
        committed = True
        _sync_directory(directory)
        return result
    finally:
        if index_tmp is not None:
            index_tmp.unlink(missing_ok=True)
        if not committed:
            for path in reversed(created):
                path.unlink(missing_ok=True)
            # Remove only empty directories created for this attempt.
            for path in reversed(created_directories):
                try:
                    path.rmdir()
                except OSError:
                    pass
        try:
            lock.unlink(missing_ok=True)
        except OSError:
            # A committed index must not be reported as rolled back because lock
            # cleanup failed. A leftover lock is fail-closed on the next writer.
            pass
