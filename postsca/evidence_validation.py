#!/usr/bin/env python3
"""Verify local package integrity, never the truth or admission of CVE claims.

Repository-owned adaptation of the evidence package integrity validator.
Read-only, with an explicit per-instance root. Never imports package code.
"""
from __future__ import annotations

from datetime import datetime, timezone
import hashlib
import io
import json
import math
import os
from pathlib import Path, PurePosixPath
import re
from typing import Any, Callable
import xml.etree.ElementTree as ET
import zipfile

MUTABLE = {"drafts", "reports", "_smoke", ".venv"}


class Invalid(ValueError):
    pass


def require(condition: bool, message: str) -> None:
    if not condition:
        raise Invalid(message)


def sha(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def strict_json(data: bytes) -> Any:
    def pairs(items: list[tuple[str, Any]]) -> dict[str, Any]:
        result: dict[str, Any] = {}
        for key, value in items:
            require(key not in result, f"Duplicate JSON key: {key}")
            result[key] = value
        return result

    def constant(value: str) -> None:
        raise Invalid(f"Non-finite JSON number: {value}")

    def floating(value: str) -> float:
        number = float(value)
        require(math.isfinite(number), "Non-finite JSON number")
        return number

    return json.loads(data.decode("utf-8"), object_pairs_hook=pairs,
                      parse_constant=constant, parse_float=floating)


def local_path(raw: str, base: Path) -> Path:
    require(isinstance(raw, str) and bool(raw), "Expected a nonempty relative path")
    posix = PurePosixPath(raw)
    require(not posix.is_absolute() and not any(x in raw for x in ("\\", ":", "\x00"))
            and ".." not in posix.parts and str(posix) == raw and raw != ".",
            f"Noncanonical package path: {raw!r}")
    path = base.joinpath(*posix.parts)
    require(path.resolve().is_relative_to(base.resolve()), f"Path escapes its scope: {raw}")
    for candidate in (path, *path.parents):
        if candidate == base:
            break
        require(not candidate.is_symlink(), f"Symlink in frozen input path: {raw}")
    return path


def integer(value: Any, minimum: int = 0) -> bool:
    return type(value) is int and value >= minimum


def pointer_value(document: Any, pointer: str) -> Any:
    require(isinstance(pointer, str) and (pointer == "" or pointer.startswith("/")),
            "Invalid JSON Pointer")
    if not pointer:
        return document
    value = document
    for encoded in pointer[1:].split("/"):
        require(re.search(r"~(?![01])", encoded) is None, "Invalid JSON Pointer escape")
        token = encoded.replace("~1", "/").replace("~0", "~")
        if isinstance(value, list):
            require(re.fullmatch(r"0|[1-9][0-9]*", token) is not None,
                    "Invalid JSON Pointer array index")
            value = value[int(token)]
        else:
            require(isinstance(value, dict), "JSON Pointer traverses a scalar")
            value = value[token]
    return value


def lines_excerpt(text: str, start: Any, end: Any) -> str:
    lines = text.splitlines()
    require(integer(start, 1) and integer(end, start) and end <= len(lines),
            f"Invalid inclusive line range {start!r}..{end!r} for {len(lines)} lines")
    return "\n".join(lines[start - 1:end]) + "\n"


def patch_hunk(text: str, locator: dict[str, Any]) -> None:
    lines = text.splitlines()
    start, end = locator["start"], locator["end"]
    header = lines[start - 1]
    require(header == locator["header"], "Patch hunk header differs")
    match = re.fullmatch(r"@@ -(\d+)(?:,(\d+))? \+(\d+)(?:,(\d+))? @@.*", header)
    require(match is not None, "Invalid unified patch hunk header")
    old_count, new_count = int(match[2] or 1), int(match[4] or 1)
    old_seen = new_seen = 0
    for line in lines[start:end]:
        require(bool(line) and line[0] in " +-\\", "Non-hunk line in selected patch hunk")
        if line.startswith("\\"):
            require(line == "\\ No newline at end of file", "Invalid patch metadata line")
        else:
            old_seen += line[0] in " -"
            new_seen += line[0] in " +"
    require((old_seen, new_seen) == (old_count, new_count), "Patch hunk is incomplete or oversized")
    require(end == len(lines) or lines[end].startswith(("@@ ", "diff --git ", "-- ")),
            "Patch locator does not end at a complete hunk boundary")
    diff_start = max((i for i in range(start - 1) if lines[i].startswith("diff --git ")), default=-1)
    require(diff_start >= 0, "No enclosing diff --git header")
    file_headers = [x for x in lines[diff_start:start - 1] if x.startswith("+++ ")]
    require(len(file_headers) == 1 and file_headers[0] == "+++ b/" + locator["file"],
            "Patch file does not match locator")


class Verifier:
    def __init__(self, root: Path) -> None:
        self.root = Path(root).resolve()
        self.checks: list[dict[str, Any]] = []
        self.cache: dict[Path, bytes] = {}
        self.sources: dict[str, dict[str, Any]] = {}
        self.fragments: dict[str, dict[str, Any]] = {}

    def run(self, code: str, path: str, pointer: str, action: Callable[[], Any]) -> Any:
        record = {"code": code, "path": path, "pointer": pointer}
        try:
            result = action()
            record.update(status="passed", message="Verified local bytes and structure")
        except Exception as exc:
            record.update(status="failed", message=f"{type(exc).__name__}: {exc}")
            result = None
        self.checks.append(record)
        return result

    def read(self, raw: str, base: Path | None = None) -> bytes:
        path = local_path(raw, self.root if base is None else base)
        if path not in self.cache:
            self.cache[path] = path.read_bytes()
        return self.cache[path]

    def document(self, raw: str) -> Any:
        return self.run("json_document", raw, "", lambda: strict_json(self.read(raw)))

    def file_record(self, record: dict[str, Any], base: Path | None = None,
                    key: str = "path") -> bytes:
        data = self.read(record[key], base)
        require(re.fullmatch(r"[0-9a-f]{64}", record["sha256"]) is not None,
                "Invalid SHA-256 representation")
        require(sha(data) == record["sha256"], "SHA-256 mismatch")
        if "size" in record:
            require(integer(record["size"]) and len(data) == record["size"], "Byte size mismatch")
        if "line_count" in record:
            require(integer(record["line_count"]) and len(data.decode("utf-8").splitlines()) == record["line_count"],
                    "Line count mismatch")
        return data

    def index(self, items: Any, key: str) -> dict[str, dict[str, Any]]:
        require(isinstance(items, list) and bool(items), "Expected a nonempty item list")
        result = {}
        for item in items:
            value = item[key]
            require(isinstance(value, str) and value and value not in result,
                    f"Empty or duplicate {key}: {value!r}")
            result[value] = item
        return result

    def source_bytes(self, identifier: str) -> bytes:
        require(identifier in self.sources, f"Unknown source ID: {identifier}")
        return self.read(self.sources[identifier]["local_path"])

    def verify_sources(self, document: Any) -> None:
        self.sources = self.index(document["sources"], "id")
        for i, record in enumerate(document["sources"]):
            def check(record: dict[str, Any] = record) -> None:
                require("size" in record, "Source byte size is required")
                self.file_record(record, key="local_path")
            self.run("source_bytes", "sources.json", f"/sources/{i}", check)

    def fragment(self, record: dict[str, Any]) -> None:
        data = self.source_bytes(record["source_id"])
        require(record["source_sha256"] == sha(data), "Fragment source SHA-256 mismatch")
        locator = record["locator"]
        kind = locator["kind"]
        if kind == "json_pointer":
            value = pointer_value(strict_json(data), locator["pointer"])
            text = value if isinstance(value, str) else json.dumps(value, ensure_ascii=False, sort_keys=True, indent=2)
            if "start" in locator or "end" in locator:
                require(isinstance(value, str), "Line selection requires a JSON string")
                text = lines_excerpt(text, locator["start"], locator["end"])
        elif kind in {"lines", "patch_hunk"}:
            full_text = data.decode("utf-8")
            text = lines_excerpt(full_text, locator["start"], locator["end"])
            if kind == "patch_hunk":
                patch_hunk(full_text, locator)
        else:
            raise Invalid(f"Unsupported locator kind: {kind!r}")
        require(text == record["excerpt"], "Excerpt differs from the exact located source text")
        require(sha(text.encode("utf-8")) == record["excerpt_sha256"], "Excerpt SHA-256 mismatch")

    def verify_fragments(self, document: Any) -> None:
        self.fragments = self.index(document["fragments"], "id")
        for i, fragment in enumerate(document["fragments"]):
            self.run("fragment_exact", "fragments.json", f"/fragments/{i}",
                     lambda fragment=fragment: self.fragment(fragment))

    def references(self, document: Any, path: str, pointer: str = "") -> None:
        if isinstance(document, dict):
            for key, value in document.items():
                child = pointer + "/" + key.replace("~", "~0").replace("/", "~1")
                if key in {"evidence", "source_ids"}:
                    def check(value: Any = value, key: str = key) -> None:
                        require(isinstance(value, list), f"{key} must be a list")
                        known = self.fragments if key == "evidence" else self.sources
                        for identifier in value:
                            require(isinstance(identifier, str) and identifier in known,
                                    f"Unknown {key} reference: {identifier!r}")
                    self.run("evidence_references", path, child, check)
                self.references(value, path, child)
        elif isinstance(document, list):
            for i, value in enumerate(document):
                self.references(value, path, f"{pointer}/{i}")

    def fact_check(self, check: dict[str, Any]) -> None:
        left, right = self.source_bytes(check["left_source"]), self.source_bytes(check["right_source"])
        if check["kind"] == "source_bytes_equal":
            require(left == right, "Declared source byte equality does not hold")
        elif check["kind"] == "json_values_equal":
            lv = pointer_value(strict_json(left), check["left_pointer"])
            rv = pointer_value(strict_json(right), check["right_pointer"])
            require(json.dumps(lv, sort_keys=True) == json.dumps(rv, sort_keys=True),
                    "Declared JSON value equality does not hold")
        else:
            raise Invalid(f"Unsupported mechanical fact check: {check['kind']!r}")

    def verify_facts(self, document: Any) -> None:
        self.references(document, "facts.json")
        identifiers = set()
        for group in ("confirmed", "derived", "discrepancies", "gaps"):
            require(isinstance(document[group], list), f"Expected list: {group}")
            for i, item in enumerate(document[group]):
                require(isinstance(item["id"], str) and item["id"] not in identifiers, "Duplicate fact ID")
                identifiers.add(item["id"])
                for j, check in enumerate(item.get("checks", [])):
                    self.run("fact_mechanical_check", "facts.json", f"/{group}/{i}/checks/{j}",
                             lambda check=check: self.fact_check(check))

    def manifest(self, document: Any, base: Path, inventory: bool) -> None:
        records = self.index(document["files"], "path")
        require(len({name.casefold() for name in records}) == len(records), "Case-colliding manifest paths")
        prefix = "" if base == self.root else "context/"
        for i, record in enumerate(document["files"]):
            def check(record: dict[str, Any] = record) -> None:
                require("size" in record, "Manifest byte size is required")
                if inventory:
                    require(PurePosixPath(record["path"]).parts[0] not in MUTABLE
                            and "__pycache__" not in PurePosixPath(record["path"]).parts
                            and PurePosixPath(record["path"]).suffix not in {".pyc", ".pyo"}
                            and record["path"] != "package-manifest.json", "Manifest includes mutable/self entry")
                self.file_record(record, base)
            self.run("manifest_file", prefix + ("package-manifest.json" if inventory else "snapshot-manifest.json"),
                     f"/files/{i}", check)
        if inventory:
            actual = set()
            for directory, dirs, files in os.walk(self.root, followlinks=False):
                current = Path(directory)
                dirs[:] = [name for name in dirs if name != "__pycache__"
                           and not (current == self.root and name in MUTABLE)]
                for name in dirs:
                    require(not (current / name).is_symlink(), f"Symlink in frozen inventory: {current / name}")
                for name in files:
                    path = current / name
                    relative = path.relative_to(self.root)
                    if path.suffix in {".pyc", ".pyo"} or relative.as_posix() == "package-manifest.json":
                        continue
                    require(not path.is_symlink(), f"Symlink in frozen inventory: {relative.as_posix()}")
                    actual.add(relative.as_posix())
            require(actual == set(records),
                    f"Frozen inventory mismatch; unlisted={sorted(actual - set(records))}; missing={sorted(set(records) - actual)}")

    def docx(self, document: Any) -> None:
        context = self.root / "context"
        source = document["source"]
        data = self.file_record(source, context)
        require(source["zip_member"] == "word/document.xml", "Unexpected DOCX XML member")
        with zipfile.ZipFile(io.BytesIO(data)) as archive:
            xml = archive.read(source["zip_member"])
        require(sha(xml) == source["xml_sha256"], "DOCX XML SHA-256 mismatch")
        w = "{http://schemas.openxmlformats.org/wordprocessingml/2006/main}"
        w14 = "{http://schemas.microsoft.com/office/word/2010/wordml}"
        body = ET.fromstring(xml).find(w + "body")
        require(body is not None, "DOCX body missing")
        blocks = list(body)
        paragraphs = [p for p in blocks if p.tag == w + "p"]
        rows = document["paragraphs"]
        require(isinstance(rows, list) and bool(rows), "Empty section extraction")
        def visible(p: ET.Element) -> str:
            return "".join((n.text or "") if n.tag == w + "t" else "\t" if n.tag == w + "tab"
                           else "\n" if n.tag in {w + "br", w + "cr"} else "" for n in p.iter())
        previous = None
        ids = set()
        for row in rows:
            index = row["body_block_index_zero_based"]
            require(integer(index) and index < len(blocks), "Invalid DOCX block index")
            require(previous is None or index == previous + 1, "Extracted section paragraphs are not contiguous")
            previous = index
            p = blocks[index]
            require(p.tag == w + "p", "Extraction points at a non-paragraph block")
            native_id = p.get(w14 + "paraId")
            require(row["id"] == "docx-para-" + native_id and row["w14_para_id"] == native_id,
                    "DOCX paragraph ID mismatch")
            require(row["id"] not in ids, "Duplicate DOCX paragraph ID")
            ids.add(row["id"])
            require(row["xml_xpath"] == f"/w:document/w:body/w:p[{paragraphs.index(p) + 1}]",
                    "DOCX paragraph XPath mismatch")
            text = visible(p)
            require(text == row["text"] and sha(text.encode("utf-8")) == row["text_sha256"],
                    "Extracted DOCX paragraph text/hash mismatch")
        require(rows[0]["id"] == document["start_inclusive"] and rows[0]["text"].startswith("2.4 "),
                "Section start mismatch")
        require(previous + 1 < len(blocks) and visible(blocks[previous + 1]) == document["end_exclusive_heading"]
                and document["end_exclusive_heading"].startswith("2.5 "), "Section end mismatch")
        expected = ("Exact visible text of section 2.4\n" + f"Source: {source['path']}\n"
                    + f"DOCX SHA-256: {source['sha256']}\n"
                    + "Paragraph labels below are extraction metadata, not part of the original text.\n\n"
                    + "\n\n".join(f"[{row['id']}; section {row['section']}]\n{row['text']}" for row in rows) + "\n")
        require(self.read("section-2.4.txt", context).decode("utf-8").replace("\r\n", "\n") == expected,
                "Section TXT does not reproduce the JSON extraction")

    def capabilities(self, document: Any) -> None:
        context = self.root / "context"
        for group in ("implementation_files", "standalone_validator_files"):
            self.index(document[group], "path")
            for i, record in enumerate(document[group]):
                self.run("capability_file", "context/supported-go-checks.json", f"/{group}/{i}",
                         lambda record=record: self.file_record(record, context))
        canonical = json.dumps(document["implementation_files"], sort_keys=True, separators=(",", ":")).encode("utf-8")
        require(sha(canonical) == document["implementation_snapshot_sha256"], "Implementation inventory digest mismatch")
        for name, record in document["schema_context"].items():
            self.run("capability_schema", "context/supported-go-checks.json", f"/schema_context/{name}",
                     lambda record=record: self.file_record(record, context))
        refs = document["source_refs"]
        thesis_ids = {row["id"] for row in strict_json(self.read("section-2.4.json", context))["paragraphs"]}
        for name, record in refs.items():
            def check(record: dict[str, Any] = record) -> None:
                text = self.file_record(record, context).decode("utf-8")
                lines_excerpt(text, record["line_start"], record["line_end"])
            self.run("capability_source_ref", "context/supported-go-checks.json", f"/source_refs/{name}", check)
        def walk(value: Any) -> None:
            if isinstance(value, dict):
                for key, child in value.items():
                    if key in {"evidence_refs", "thesis_paragraph_refs"}:
                        require(isinstance(child, list), f"{key} must be a list")
                        known = refs if key == "evidence_refs" else thesis_ids
                        for ref in child:
                            require(isinstance(ref, str) and ref in known, f"Unknown capability reference: {ref!r}")
                    walk(child)
            elif isinstance(value, list):
                for child in value:
                    walk(child)
        walk(document)

    def verify(self, fragment_id: str | None) -> dict[str, Any]:
        actions = [
            ("sources.json", self.verify_sources),
            ("fragments.json", self.verify_fragments),
            ("facts.json", self.verify_facts),
            ("module-attribution.json", lambda d: self.references(d, "module-attribution.json")),
            ("context/snapshot-manifest.json", lambda d: self.manifest(d, self.root / "context", False)),
            ("context/section-2.4.json", self.docx),
            ("context/supported-go-checks.json", self.capabilities),
            ("package-manifest.json", lambda d: self.manifest(d, self.root, True)),
        ]
        for path, action in actions:
            document = self.document(path)
            if document is not None:
                self.run("document_integrity", path, "", lambda document=document, action=action: action(document))
        if fragment_id is not None:
            self.run("requested_fragment", "fragments.json", "",
                     lambda: require(fragment_id in self.fragments, f"Unknown fragment: {fragment_id}"))
        failed = sum(check["status"] == "failed" for check in self.checks)
        return {
            "format_version": "1.0.0",
            "checked_at_utc": datetime.now(timezone.utc).isoformat(),
            "purpose": "local_package_integrity_only",
            "integrity_status": "failed" if failed else "passed",
            "content_verification": "not_performed",
            "activation_allowed": False,
            "limitations": [
                "Hashes and local references do not authenticate a remote publisher or establish CVE claim truth.",
                "Mechanical equality checks validate declared byte/JSON equalities, not the accompanying interpretations.",
                "No profile admission, vulnerability analysis, benchmark, or network retrieval is performed.",
                "The manifest is a local integrity baseline, not a signed trust anchor.",
            ],
            "summary": {"passed": len(self.checks) - failed, "failed": failed,
                        "sources": len(self.sources), "fragments": len(self.fragments)},
            "checks": self.checks,
        }

