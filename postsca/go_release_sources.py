"""Declaration excerpts from checksum-pinned Go releases in the module cache."""
import base64
import hashlib
from io import BytesIO
import os
from pathlib import Path
import re
import shutil
import subprocess
import tempfile
from zipfile import BadZipFile, ZipFile

from .evidence_validation import require, sha, strict_json


_GO_LITERALS = re.compile(r"""//[^\n]*|/\*[\s\S]*?\*/|`[^`]*`|"(?:\\.|[^"\\\n])*"|'(?:\\.|[^'\\\n])*'""")
_DECLARATION = re.compile(r"^(?P<decl>func (?:\((?P<receiver>[A-Za-z_]\w*) (?P<type>\*?[A-Za-z_]\w*)\) )?"
                          r"(?P<name>[A-Za-z_]\w*)\([\w (),.*\[\]]*\)[\w (),.*\[\]]*) \{\r?$", re.ASCII | re.M)


def release_excerpt(raw, module, version, member, spans):
    """Reconstruct a small production-source excerpt from one exact Go proxy ZIP."""
    require(isinstance(module, str) and re.fullmatch(r"[a-z0-9.-]+(?:/[a-z0-9._-]+)+", module)
            and not {".", ".."}.intersection(module.split("/"))
            and isinstance(version, str) and re.fullmatch(r"v\d+\.\d+\.\d+(?:-[A-Za-z0-9.-]+)?", version),
            "Invalid module release")
    require(isinstance(member, str) and re.fullmatch(r"(?:[\w-]+/)*[\w-]+\.go", member, re.ASCII)
            and not member.endswith("_test.go"), "Expected a production Go file")
    key = f"{module}@{version}/{member}"
    try:
        with ZipFile(BytesIO(raw)) as archive:
            require(archive.namelist().count(key) == 1 and archive.getinfo(key).file_size <= 2 * 1024 * 1024,
                    "Expected one bounded production file in the release")
            code = archive.read(key)
    except BadZipFile as exc:
        raise ValueError("Invalid Go release archive") from exc
    lines = code.decode("utf-8").splitlines()
    require(isinstance(spans, list) and 1 <= len(spans) <= 16, "Invalid release excerpt spans")
    excerpts = []
    previous = 0
    for pair in spans:
        require(isinstance(pair, list) and len(pair) == 2 and all(type(n) is int for n in pair),
                "Expected integer release line numbers")
        start, end = pair
        require(previous < start <= end <= len(lines) and end - start < 40, "Invalid release line range")
        previous = end
        text = "\n".join(lines[start-1:end])
        require(0 < len(text) <= 7000, "Invalid release excerpt size")
        excerpts.append({"module":module, "version":version, "file":member, "first_line":start,
                         "last_line":end, "text":text})
    return {"file":member, "spans":spans, "archive_sha256":sha(raw), "file_sha256":sha(code), "excerpts":excerpts}


def release_build_header(raw, module, version, member):
    """Project only an ordinary build constraint from a named production source file."""
    require(re.fullmatch(r"[a-z0-9.-]+(?:/[a-z0-9._-]+)*", module)
            and not {".", ".."}.intersection(module.split("/"))
            and re.fullmatch(r"v\d+\.\d+\.\d+(?:-[A-Za-z0-9.-]+)?", version),
            "Invalid release identity for build header")
    require(isinstance(member, str) and re.fullmatch(r"(?:[\w-]+/)*[a-zA-Z0-9_]+\.go", member, re.ASCII)
            and not member.endswith("_test.go"), "Expected a production Go file")
    key = f"{module}@{version}/{member}"
    try:
        with ZipFile(BytesIO(raw)) as archive:
            require(archive.namelist().count(key) == 1 and archive.getinfo(key).file_size <= 2 * 1024 * 1024,
                    "Expected one bounded release file")
            code = archive.read(key)
    except BadZipFile as exc:
        raise ValueError("Invalid Go release archive") from exc
    lines = code.decode("utf-8").splitlines()
    header = []
    block_comment = False
    for n, line in enumerate(lines, 1):
        text = line.strip()
        while block_comment or text.startswith("/*"):
            start = 0 if block_comment else 2
            closing = text.find("*/", start)
            block_comment = closing < 0
            text = "" if block_comment else text[closing + 2:].strip()
            if block_comment:
                break
        if not text:
            continue
        if re.match(r"^package\s+[A-Za-z_]\w*\s*(?://.*)?$", text):
            break
        require(text.startswith("//"), "Unsupported source before Go package clause")
        if text == line.strip() and re.fullmatch(r"//go:build [!&|() A-Za-z0-9_.]+", text):
            header.append({"line": n, "directive": line})
    else:
        raise ValueError("Missing Go package clause")
    require(len(header) == 1, "Expected one explicit go:build directive")
    return {"module": module, "version": version, "file": member, "archive_sha256": sha(raw),
            "file_sha256": sha(code), "build_header": header[0]}


def _function_body(code, method):
    depth = 1
    for brace in re.finditer(r"[{}]", code[method.end():]):
        depth += 1 if brace[0] == "{" else -1
        if not depth:
            return code[method.end():method.end() + brace.start()]
    return ""


def _same_receiver_calls(code, member, method, prefixes):
    """Locate possible calls spelled on an unchanged receiver variable in simple wrappers."""
    receiver = method["receiver"]
    body = _function_body(code, method)
    # Restrict to wrappers using this variable only as a direct method receiver.
    # Other uses include reassignment, shadowing, taking its address or passing it on.
    if re.search(r"\bfunc\b|\b" + re.escape(receiver) + r"\b(?!\.[A-Za-z_]\w*\()", body):
        return []
    calls = []
    for call in re.finditer(r"^[ \t]*(?:return\s+|if\s+[A-Za-z_]\w*\s*:=\s*)"
                            + re.escape(receiver) + r"\.(\w+)\(", body, re.M | re.ASCII):
        if call[1].lower().startswith(prefixes):
            calls.append({"file": member, "line": 1 + code.count("\n", 0, method.end() + call.start(1)),
                          "receiver_type": method["type"], "caller": method["name"], "callee": call[1]})
    return calls


def _direct_return_calls(member, code, families, targets):
    """Locate direct return calls with a same-file declared receiver and target method."""
    tokens = _masked_code(code)
    methods = {(m["type"], m["name"]): m for m in _DECLARATION.finditer(tokens) if m["type"]}
    structs = {s[1]: s[2] for s in re.finditer(r"^type ([A-Za-z_]\w*) struct \{\r?\n(.*?)^\}",
                                               tokens, re.M | re.S | re.ASCII)}
    result = []
    for (caller_type, name), method in methods.items():
        if name not in families:
            continue
        receiver = method["receiver"]
        body = _function_body(tokens, method)
        # An unqualified use could introduce a new receiver binding or take its address.
        if re.search(r"\bfunc\b|\b" + receiver + r"\b(?!\.[A-Za-z_]\w*)", body, re.ASCII):
            continue
        expr = (rf"^[ \t]*return[ \t]+{receiver}\.(?:(?P<field>[A-Za-z_]\w*)\.)?"
                rf"(?P<callee>[A-Za-z_]\w*)\([^();\n]*\)[ \t]*\r?$")
        for call in re.finditer(expr, body, re.M | re.ASCII):
            if call["callee"] not in targets:
                continue
            target_type = caller_type
            if field := call["field"]:
                declaration = re.search(rf"^[ \t]*{field}[ \t]+(\*?[A-Za-z_]\w*)[ \t]*$",
                                        structs.get(caller_type.lstrip("*"), ""), re.M | re.ASCII)
                if declaration is None:
                    continue
                target_type = declaration[1]
            target = methods.get((target_type, call["callee"]))
            if target is not None:
                result.append({"file": member, "line": 1 + tokens.count("\n", 0, method.end() + call.start("callee")),
                               "caller": name, "receiver_type": caller_type, "callee": call["callee"],
                               "target_receiver_type": target_type,
                               "target_declaration_line": 1 + tokens.count("\n", 0, target.start()),
                               **({"receiver_field": field} if field else {})})
    return result


def _masked_code(code):
    return _GO_LITERALS.sub(lambda m: re.sub(r"[^\n]", " ", m[0]), code)


def _api_excerpts(member, code, families, include_calls):
    declarations, calls = [], []
    prefixes = tuple(name.lower() for name in families)
    # Mask literals/comments first, preserving character offsets and lines.
    tokens = _masked_code(code)
    for match in _DECLARATION.finditer(tokens):
        if match["name"].startswith(tuple(families)) and match["decl"] == code[match.start("decl"):match.end("decl")]:
            declarations.append({"file": member, "line": 1 + code.count("\n", 0, match.start()),
                                 "declaration": match["decl"]})
        if include_calls and match["receiver"] and match["name"].lower().startswith(prefixes):
            calls.extend(_same_receiver_calls(tokens, member, match, prefixes))
    return declarations, calls


def _pinned_archive(component, version):
    """Resolve an approved module version via Go and verify the exact ZIP before parsing."""
    spec = f"{component}@{version}"
    pins = strict_json(Path(__file__).with_name("go_release_pins.json").read_bytes())
    pin = pins.get(spec)
    require(pin is not None and 0 < pin["size"] <= 16 * 1024 * 1024, "Go release is not pinned")
    go = shutil.which(os.environ.get("POSTSCA_GO", "go"))
    require(go is not None, "Install Go or set POSTSCA_GO to fetch pinned module sources")
    # Keep the caller's go.mod, go.sum and workspace out of the evidence lookup.
    env = dict(os.environ, GOWORK="off", GOTOOLCHAIN="local", GOFLAGS="", GO111MODULE="on")
    try:
        with tempfile.TemporaryDirectory() as work:
            result = subprocess.run([str(Path(go).resolve()), "mod", "download", "-json", spec],
                                    cwd=work, env=env, capture_output=True, timeout=180, check=True)
    except (OSError, subprocess.SubprocessError) as exc:
        raise ValueError(f"Go could not download {spec}. Check the module cache and GOPROXY") from exc
    entry = strict_json(result.stdout)
    require(isinstance(entry, dict) and entry.get("Path") == component and entry.get("Version") == version
            and not entry.get("Error") and isinstance(entry.get("Zip"), str), "Unexpected Go release metadata")
    path = Path(entry["Zip"])
    require(path.is_absolute() and not path.is_symlink() and path.is_file(), "Invalid Go release ZIP path")
    with path.open("rb") as stream:
        raw = stream.read(pin["size"] + 1)
    require(len(raw) == pin["size"] and sha(raw) == pin["sha256"], "Pinned Go release archive mismatch")
    return raw, pin["sha256"]


def release_declarations(component, version, families, *, include_calls=False, identifiers=None, package_path=None,
                         direct_return_targets=None, compact_identifiers=False, include_packages=False):
    """Extract declarations from one exact package in the pinned module archive."""
    require(isinstance(component, str) and re.fullmatch(r"[a-z0-9.-]+(?:/[a-z0-9._-]+)+", component)
            and ".." not in component.split("/") and "." not in component.split("/"), "Invalid Go release module")
    require(isinstance(version, str) and re.fullmatch(r"v\d+\.\d+\.\d+(?:-[A-Za-z0-9.-]+)?", version),
            "Invalid Go release tag")
    require(isinstance(families, list) and 0 < len(families) <= 16 and all(isinstance(name, str)
            and re.fullmatch(r"[A-Z][A-Za-z0-9_]{0,63}", name) for name in families),
            "Expected public Go declaration names")
    subdir = ""
    if package_path is not None and package_path != component:
        require(isinstance(package_path, str) and package_path.startswith(component + "/"),
                "Go release package must be inside the pinned module")
        subdir = package_path[len(component) + 1:]
        require(all(re.fullmatch(r"[a-zA-Z0-9_-][a-zA-Z0-9._-]*", part) for part in subdir.split("/")),
                "Invalid Go release package path")
    if identifiers is not None:
        require(isinstance(identifiers, list) and 0 < len(identifiers) <= 16
                and all(isinstance(name, str) and re.fullmatch(r"[a-zA-Z_]\w{0,63}", name, re.ASCII)
                        for name in identifiers) and len(set(identifiers)) == len(identifiers),
                "Expected distinct Go identifiers for the release index")
        name_pattern = re.compile(r"\b(?:" + "|".join(identifiers) + r")\b")
    if direct_return_targets is not None:
        require(isinstance(direct_return_targets, list) and 0 < len(direct_return_targets) <= 16
                and all(isinstance(n, str) and re.fullmatch(r"[A-Z][A-Za-z0-9_]{0,63}", n) for n in direct_return_targets),
                "Expected public Go method names for direct return calls")
    raw, archive_sha256 = _pinned_archive(component, version)
    declarations, calls, return_calls, digest = [], [], [], hashlib.sha256()
    inventory = {"identifiers": identifiers, "scope": "all root-package non-test .go files in this archive",
                 "files": [], "occurrences": []}
    if package_path:
        inventory["scope"] = f"all non-test .go files of {package_path} in this archive"
    prefix = f"{component}@{version}/"
    package_dirs = set()
    with ZipFile(BytesIO(raw)) as archive:
        for filename in sorted(archive.namelist()):
            data = archive.read(filename)
            digest.update(f"{sha(data)}  {filename}\n".encode())
            member = filename.removeprefix(prefix)
            if include_packages and member.endswith(".go") and not member.endswith("_test.go"):
                package_dirs.add(member.rpartition("/")[0])
            if member.rpartition("/")[0] != subdir or not member.endswith(".go") or member.endswith("_test.go"):
                continue
            code = data.decode("utf-8")
            signatures, possible_calls = _api_excerpts(member, code, families, include_calls)
            declarations.extend(signatures)
            calls.extend(possible_calls)
            if direct_return_targets:
                return_calls.extend(_direct_return_calls(member, code, families, direct_return_targets))
            if identifiers is not None:
                inventory["files"].append({"file": member, "sha256": sha(data)})
                for line, content in enumerate(_masked_code(code).split("\n"), 1):
                    for occurrence in name_pattern.finditer(content):
                        inventory["occurrences"].append({"file": member, "line": line, "name": occurrence[0],
                                                         "code": content.strip()})
    require(declarations, "No matching exported Go declarations in the pinned release")
    if compact_identifiers:
        require(identifiers is not None, "Compact locations require an identifier index")
        # Keep each occurrence, including repeated uses on one line. File hashes
        # and line numbers locate the original text without repeating long lines.
        locations = {name: {} for name in identifiers}
        for item in inventory.pop("occurrences"):
            locations[item["name"]].setdefault(item["file"], []).append(item["line"])
        inventory["locations"] = locations
    return {"component": component, "version": version, "families": families,
            **({"package_inventory": sorted(component + ("/" + d if d else "") for d in package_dirs)}
               if include_packages else {}),
            **({"package_path": package_path} if package_path else {}),
            **({"direct_return_index": {"targets": direct_return_targets, "calls": return_calls}}
               if direct_return_targets else {}),
            "archive_sha256": archive_sha256, "go_sum": "h1:" + base64.b64encode(digest.digest()).decode(),
            "declarations": declarations, **({"same_receiver_calls": calls} if include_calls else {}),
            **({"identifier_index": inventory} if identifiers is not None else {})}
