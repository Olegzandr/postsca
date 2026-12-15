"""Locate explicitly written settings in the project, without loading them into the target."""

import hashlib
import json
import os
from decimal import Decimal, InvalidOperation
from pathlib import Path
import re

import yaml

from .domain_observations import OPERATORS
from .environment_bindings import environment_paths


HANDLER = "environment.repository_setting"
UNRESOLVED = "repository_setting_unresolved"
CONFLICT = "repository_setting_conflict"
UNRESOLVED_REASON = "Значение не определено по коду"
CONFLICT_REASON = "Найденные значения настройки противоречат друг другу"
_ROOTS = {"build", "runtime", "deployment"}
_SKIP_DIRS = {".git", ".hg", ".svn", ".venv", ".postsca-cache", "__pycache__", "node_modules", "vendor"}
_DOTENV = re.compile(r"^[ \t]*(?:export[ \t]+)?([a-zA-Z_][a-zA-Z0-9_]*)[ \t]*=[ \t]*(.*)$")
_UNRESOLVED = object()
_YAML_TAG = "tag:yaml.org,2002:"


class _ConfigLoader(yaml.SafeLoader):
    # YAML 1.2 keeps on/off/yes/no as strings. JSON is a subset of this spelling.
    yaml_implicit_resolvers = {key: [(tag, pattern) for tag, pattern in rules
                                    if tag != "tag:yaml.org,2002:bool"]
                               for key, rules in yaml.SafeLoader.yaml_implicit_resolvers.items()}


_ConfigLoader.add_implicit_resolver("tag:yaml.org,2002:bool", re.compile(r"^(?:true|false)$", re.I), "tTfF")
_ConfigLoader.add_implicit_resolver("tag:yaml.org,2002:float", re.compile(r"^[+-]?[0-9]+(?:\.[0-9]+)?[eE][+-]?[0-9]+$"),
                                    "+-0123456789")


def _children(node, key, seen=frozenset()):
    if not isinstance(node, yaml.MappingNode) or node.tag != _YAML_TAG + "map" or node in seen:
        return []
    exact = [(name.start_mark, child) for name, child in node.value
             if name.tag == _YAML_TAG + "str" and name.value == key]
    if exact:
        return exact
    for name, child in node.value:
        if name.tag == _YAML_TAG + "merge":
            bases = child.value if isinstance(child, yaml.SequenceNode) else (child,)
            for base in bases:
                inherited = _children(base, key, seen | {node})
                if inherited:
                    return inherited
    return []


def _select(node, path):
    for mark, child in _children(node, path[0]):
        if len(path) == 1:
            yield mark, child
        else:
            yield from _select(child, path[1:])


def _dotenv_value(value):
    if not value.startswith(("'", '"')):
        value = re.split(r"\s+#", value, maxsplit=1)[0].rstrip()
        return _UNRESOLVED if "$" in value else value
    match = re.fullmatch(r"('([^']*)'|\"((?:[^\"\\]|\\.)*)\")(?:[ \t]+#.*)?", value.rstrip())
    if not match:
        return _UNRESOLVED
    if match[2] is not None:
        return match[2]
    if "$" not in match[3]:
        try:
            return json.loads(match[1])
        except ValueError:
            pass
    return _UNRESOLVED


def _feature(node, feature, *, dotenv=False):
    if dotenv:
        if feature == "value.boolean" and node in ("true", "false"):
            return node == "true"
        if feature == "value.integer" and isinstance(node, str) and re.fullmatch(r"[+-]?[0-9]{1,128}", node):
            return int(node)
        return _literal_feature(node, feature)
    if feature == "value.length" and node.tag in {_YAML_TAG + "seq", _YAML_TAG + "map"}:
        return len(node.value)
    if feature == "value.string_set" and node.tag == _YAML_TAG + "seq":
        elements = [_feature(item, "value.string") for item in node.value]
        return set(elements) if _UNRESOLVED not in elements else _UNRESOLVED
    if isinstance(node, yaml.ScalarNode):
        if feature == "value.integer" and node.tag == _YAML_TAG + "float":
            try:
                number = Decimal(node.value.replace("_", ""))
                if number.is_finite() and number.adjusted() < 4096 and number == number.to_integral_value():
                    return int(number)
            except InvalidOperation:
                pass
            return _UNRESOLVED
        loader = _ConfigLoader("")
        try:
            return _literal_feature(loader.construct_object(node), feature)
        except (ValueError, yaml.YAMLError):
            pass
        finally:
            loader.dispose()
    return _UNRESOLVED


def _literal_feature(value, feature):
    if feature == "value.length" and type(value) is str:
        return len(value.encode("utf-8"))  # Go len counts bytes.
    expected_type = {"value.boolean": bool, "value.integer": int, "value.string": str}.get(feature)
    return value if type(value) is expected_type else _UNRESOLVED


def _compare(actual, operation, expected):
    if _UNRESOLVED in (actual, expected):
        return None
    if isinstance(actual, set) and isinstance(expected, list):
        expected = set(expected)
    def normalize(item):
        if type(actual) is int and type(item) is float and item.is_integer():
            return int(item)
        return item
    if operation == "in":
        options = map(normalize, expected)
        return any(type(actual) is type(item) and actual == item for item in options)
    expected = normalize(expected)
    if type(actual) is not type(expected):
        return None
    if operation in OPERATORS:
        return OPERATORS[operation](actual, expected)
    if operation == "contains_all":
        return expected <= actual
    if operation == "contains_any":
        return bool(expected & actual)
    if operation == "matches_class" and expected == "json.array_of_strings":
        try:
            items = json.loads(actual)
        except ValueError:
            return False
        return isinstance(items, list) and all(isinstance(item, str) for item in items)
    return None


def _walk_error(error):
    raise error


def _reject_json_constant(token):
    raise ValueError(f"Invalid JSON constant: {token}")


def _conflicting(values):
    known = [value for value in values if value is not _UNRESOLVED]
    return bool(known) and any(value != known[0] for value in known[1:])


class RepositorySettings:
    def __init__(self, directory, cache):
        self.directory = Path(directory)
        self.documents = []
        self.unreadable = []
        for root, dirs, names in os.walk(directory, onerror=_walk_error):
            dirs[:] = sorted(name for name in dirs if name not in _SKIP_DIRS and Path(root, name) != cache)
            for name in sorted(names):
                path = Path(root, name)
                dotenv = name == ".env" or name.startswith(".env.") and name not in {".env.example", ".env.sample", ".env.template"}
                if not dotenv and path.suffix.lower() not in {".yaml", ".yml", ".json"}:
                    continue
                if path.is_symlink() or not path.is_file():
                    continue
                raw = path.read_bytes()
                try:
                    source = raw.decode("utf-8-sig")
                    if dotenv:
                        docs = [[(m[1], line_no, m.start(1) + 1, _dotenv_value(m[2]))
                                 for line_no, line in enumerate(source.splitlines(), 1)
                                 if (m := _DOTENV.match(line))]]
                    else:
                        if path.suffix.lower() == ".json":
                            # Keep duplicate keys in the position-aware parse below, where conflicting
                            # declarations can be reported with both positions.
                            json.loads(source, parse_int=str, parse_float=str, parse_constant=_reject_json_constant)
                        docs = list(yaml.compose_all(source, Loader=_ConfigLoader))
                except (ValueError, RecursionError, yaml.YAMLError):
                    self.unreadable.append(path.relative_to(self.directory).as_posix())
                    continue
                digest = hashlib.sha256(raw).hexdigest()
                self.documents.extend((path.as_posix(), digest, dotenv, doc) for doc in docs)

    def embedded_boolean(self, reference):
        """Read one bool from a source-bound JSON map with a verified digest."""
        for file, digest, dotenv, doc in self.documents:
            if (dotenv or Path(file) != Path(reference["file"]) or digest != reference["sha256"]
                    or not isinstance(doc, yaml.MappingNode)):
                continue
            entries = _children(doc, reference["key"])
            if (len(entries) != 1 or any(_feature(node, "value.boolean") is _UNRESOLVED for _, node in doc.value)
                    or len({key.value for key, _ in doc.value}) != len(doc.value)):
                return None
            mark, node = entries[0]
            value = _feature(node, "value.boolean")
            if type(value) is bool:
                return value, {"file": file, "line": mark.line + 1, "column": mark.column + 1, "sha256": digest,
                               "detail": "Embedded JSON setting used by this server instance"}
        return None

    def check(self, request):
        root, path, other = environment_paths(request)
        params = request["condition"]["parameters"]
        expected = params["expected"]
        results = []
        subjects, operands_found = [], []
        evidence = []
        for file, digest, dotenv, doc in self.documents:
            if dotenv:
                if root == "build" or len(path) != 1:
                    continue
                def locate(parts):
                    return [(line, column, value) for key, line, column, value in doc if parts == (key,)]
            else:
                # Respect explicit context namespaces whenever the file uses them.
                prefix = (root,) if any(_children(doc, r) for r in _ROOTS) else ()
                def locate(parts):
                    return [(mark.line + 1, mark.column + 1, value) for mark, value in _select(doc, prefix + parts)]
            settings = locate(path)
            if not settings:
                continue
            operands = locate(other) if other else []
            for line, column, _ in [*settings, *operands]:
                evidence.append({"file": file, "line": line, "column": column, "sha256": digest,
                                 "detail": "Ключ настройки в файле репозитория"})
            actual = [_feature(item, params["feature"], dotenv=dotenv) for _, _, item in settings]
            given = ([_feature(item, expected["feature"], dotenv=dotenv) for _, _, item in operands]
                     if other else [expected["literal"]])
            subjects.extend(actual)
            if other:
                operands_found.extend(given)
            if not given or _UNRESOLVED in actual or _UNRESOLVED in given:
                results.append(None)
                continue
            results.append(_compare(actual[0], params["operator"], given[0]))
        if _conflicting(subjects) or _conflicting(operands_found):
            value, code, reason = "UNKNOWN", CONFLICT, CONFLICT_REASON
        elif not results and not self.unreadable:
            value, code, reason = "FALSE", "repository_setting_absent", "Настройка не найдена в репозитории"
        elif not results or None in results:
            value, code, reason = "FALSE", UNRESOLVED, UNRESOLVED_REASON
        elif results[0]:
            value, code, reason = "TRUE", "repository_setting_match", "Найденное в репозитории значение удовлетворяет условию"
        else:
            value, code, reason = "FALSE", "repository_setting_mismatch", "Найденное в репозитории значение не удовлетворяет условию"
        basis = {"code": code, "reason": reason, "evidence": evidence, "setting": {"root": root, "path": list(path)}}
        if self.unreadable:
            basis["unparsed_files"] = self.unreadable
        return value, basis
