"""Project Go changes onto attributable operations and regression expectations."""
import re

from .evidence_validation import require, sha
from .go_release_sources import _DECLARATION


NAME = r"[A-Za-z_]\w{0,95}"
OPERAND = rf"{NAME}(?:\.{NAME}){{0,3}}"
CALL = re.compile(rf"\b({NAME}\.[A-Z]\w{{0,95}})\s*\(", re.ASCII)
FUNCTION = re.compile(rf"\bfunc\s+(?:\([^()]*\)\s*)?({NAME})\s*\(", re.ASCII)
LITERALS = re.compile(r'''"(?:\\.|[^"\\])*"|'(?:\\.|[^'\\])*'|`[^`]*`|//.*''')
HUNK = re.compile(r"^@@ -[0-9]+(?:,[0-9]+)? \+([0-9]+)(?:,[0-9]+)? @@(.*)")
COMPARE = re.compile(rf"^if\s+({OPERAND})\s*!=\s*({OPERAND})\s*\{{\s*$", re.ASCII)
OUTPUT_COMPARE = re.compile(rf"^if\s+({OPERAND}\.String\(\))\s*!=\s*({OPERAND})\s*\{{\s*$", re.ASCII)
EQUAL = re.compile(rf"^if\s+!(?:bytes|slices)\.Equal\(({OPERAND}),\s*({OPERAND})\)\s*\{{\s*$", re.ASCII)
ASSIGN = re.compile(rf"^({NAME})\s*:=\s*({OPERAND})\s*\([^()]*\)$", re.ASCII)
GO_PATH = r"(?:[A-Za-z0-9_.-]+/)*[A-Za-z0-9_.-]+\.go"
SHA1 = r"[0-9a-f]{40}"
HEADER_FUNCTION = re.compile(rf"^func\s+(?:\((?:{NAME}\s+)?(\*?{NAME})\)\s*)?({NAME})\s*\(", re.ASCII)


def _hunks(patch):
    hunk = []
    line = None
    symbol = None
    for raw in patch.splitlines():
        if match := HUNK.match(raw):
            if hunk:
                yield hunk
            line = int(match[1])
            owner = FUNCTION.search(match[2])
            symbol = owner[1] if owner else None
            hunk = []
        elif line is not None and raw.startswith((" ", "+")):
            # The heading supplies patch context only until the next top-level declaration.
            source_line = raw[1:]
            body = source_line.strip()
            if owner := FUNCTION.match(source_line):
                symbol = owner[1]
            elif re.match(r"^(?:\}|(?:const|var|type|func|package|import)\b)", source_line):
                symbol = None
            hunk.append((line, symbol, raw[0] == "+", body))
            line += 1
    if hunk:
        yield hunk


def _non_nil_result(code, i):
    """Attribute a non-nil expectation to the immediately preceding call, omitting its inputs."""
    line, owner, added, condition = code[i]
    match = re.fullmatch(rf"if ({NAME}) == nil \{{", condition, re.ASCII)
    if not added or not owner or not match or not i or i + 1 >= len(code):
        return None
    n, following_owner, _, following = code[i + 1]
    if n != line + 1 or following_owner != owner or not re.match(r"^t\.(?:Fatalf?|Errorf?|Fail(?:Now)?)\(", following):
        return None
    start = i - 1
    if code[start][3] == "})":
        # Recognize only straight-line fields of a single Go struct-literal argument.
        start -= 1
        while start >= 0 and re.fullmatch(rf"{NAME}: [^;={{}}]+,", code[start][3], re.ASCII):
            start -= 1
    if start < 0 or any(item[1] != owner or item[0] != line - i + j
                        for j, item in enumerate(code[start:i], start)):
        return None
    assignment = re.fullmatch(rf"({NAME}(?:, {NAME})*) :?= ({OPERAND})\((?:[^();{{}}]*\)|{OPERAND}\{{)",
                              code[start][3], re.ASCII)
    if not assignment or match[1] not in (targets := assignment[1].split(", ")):
        return None
    if code[start][3].endswith("{") != (start < i - 1):
        return None
    return {"kind": "test_call_expects_non_nil_result", "in": owner, "line": line,
            "call_line": code[start][0], "call": assignment[2], "variable": match[1],
            "result_position": targets.index(match[1]) + 1}


def _contract_facts(code, include_field_guards=False):
    """Extract signatures, config guards and checks on a returned field without code or inputs."""
    result = []
    for i, (line, owner, added, statement) in enumerate(code):
        if (decl := _DECLARATION.fullmatch(statement)) and owner == decl["name"] and owner[:1].isupper():
            result.append({"kind": "public_declaration", "line": line, "declaration": decl["decl"]})
        guard = re.fullmatch(rf"if ({NAME}\.{NAME}) \{{", statement, re.ASCII)
        nil_guard = include_field_guards and re.fullmatch(rf"if ({NAME}\.{NAME}) == nil \{{", statement, re.ASCII)
        size_guard = include_field_guards and re.fullmatch(rf"if len\(({NAME}\.{NAME})\) != ({NAME}\.{NAME}) \{{", statement, re.ASCII)
        if size_guard and added and owner and i + 1 < len(code):
            after, next_owner, _, following = code[i + 1]
            if (after == line + 1 and next_owner == owner and
                    re.fullmatch(r"return (?:nil, )?(?:errors\.New|fmt\.Errorf)\([^;{}]*\)", following)):
                result.append({"kind":"field_size_guard_returns_error", "line":line, "return_line":after,
                               "in":owner, "field":size_guard[1], "expected_size":size_guard[2]})
        if nil_guard:
            guard = nil_guard
        if guard and added and i + 1 < len(code):
            after, next_owner, _, following = code[i + 1]
            if (after == line + 1 and owner and next_owner == owner and
                    re.fullmatch(r"return (?:nil, )?errors\.New\(\s*\)", following)):
                kind = "nil_field_guard_returns_error" if nil_guard else "config_guard_returns_error"
                result.append({"kind": kind, "line": line, "return_line": after,
                               "in": owner, "flag": guard[1]})
        # A returned permissions/config record can be checked after exiting an optional callback branch.
        # Report this occurrence only. Other branches need independent evidence.
        assignment = re.fullmatch(rf"({NAME}), ({NAME}) = ({OPERAND})\([^();]*\)", statement, re.ASCII)
        if not assignment or i + 4 >= len(code):
            continue
        after = code[i + 1:i + 5]
        if [r[0] for r in after] != list(range(line + 1, line + 5)) or after[0][3] != "}":
            continue
        value, err, producer = assignment.groups()
        field = re.fullmatch(rf"if {err} == nil && {value} != nil && {value}\.({NAME}) != nil \{{",
                             after[1][3], re.ASCII)
        if not field or not all(r[2] for r in after[1:]):
            continue
        lookup = re.fullmatch(rf"if ({NAME}) := {value}\.{field[1]}\[({NAME})\]; \1 !=\s+\{{",
                              after[2][3], re.ASCII)
        if not lookup:
            continue
        checked = re.fullmatch(rf"if ({NAME}) := ({OPERAND})\((?:{OPERAND}\(\), )?{lookup[1]}\); "
                               rf"\1 != nil \{{", after[3][3], re.ASCII)
        if checked:
            result.append({"kind": "returned_field_validation", "line": line, "result_of": producer,
                           "field": field[1], "key_identifier": lookup[2], "checked_by": checked[2],
                           "check_line": after[3][0]})
    return result


def _observations(path, patch, include_result_context=False, include_contract=False, include_field_guards=False,
                  include_output_assertions=False, include_test_configuration=False):
    result = []
    test_file = path.endswith("_test.go")
    for hunk in _hunks(patch):
        active_literal = None
        code = []
        for line, owner, added, original in hunk:
            if active_literal:
                if active_literal in original:
                    active_literal = None
                continue
            stripped = LITERALS.sub(" ", original)
            if "`" in stripped or "/*" in stripped or "*/" in stripped:
                if "`" in stripped:
                    active_literal = "`"
                elif "/*" in stripped and "*/" not in stripped:
                    active_literal = "*/"
                continue
            code.append((line, owner, added, stripped.strip()))
        if include_contract and not test_file:
            result.extend(_contract_facts(code, include_field_guards))
        for i, (line, owner, added, statement) in enumerate(code):
            if not added:
                continue
            location = {"line": line, **({"in": owner} if owner else {})}
            if test_file:
                if include_test_configuration and owner and owner.startswith("Test"):
                    setting = re.fullmatch(rf"{NAME}\.SetEnvConfig\(t, &({NAME}\.{NAME}), (true|false)\)", statement)
                    if setting:
                        result.append({**location, "kind": "test_sets_config_flag",
                                       "field": setting[1], "value": setting[2] == "true"})
                if include_result_context and (observed := _non_nil_result(code, i)):
                    result.append(observed)
                # Only represent equality as the expected result when a mismatch
                # immediately reports failure. Never archive input literals or a test body.
                comparison = COMPARE.match(statement) or EQUAL.match(statement)
                if comparison is None and include_output_assertions:
                    comparison = OUTPUT_COMPARE.fullmatch(statement)
                if (not comparison or i + 1 == len(code) or code[i + 1][0] != line + 1
                        or not re.match(r"^t\.(?:Fatalf?|Errorf?|Fail(?:Now)?)\(", code[i + 1][3])):
                    continue
                if i and code[i - 1][0] == line - 1 and code[i - 1][1] == owner:
                    producer = ASSIGN.fullmatch(code[i - 1][3])
                    if producer and producer[1] in comparison.groups():
                        result.append({**location, "line": line - 1, "kind": "test_result",
                                       "variable": producer[1], "call": producer[2]})
                result.append({**location, "kind": "test_expects_equal",
                               "left": comparison[1], "right": comparison[2]})
            else:
                if include_result_context and re.fullmatch(r"return (?:nil, )?errors\.New\(\s*\)", statement):
                    result.append({**location, "kind": "returns_non_nil_error", "call": "errors.New"})
                if match := re.match(rf"^const\s+({NAME})\s*=\s*(\d{{1,6}})$", statement, re.ASCII):
                    result.append({**location, "kind": "integer_constant", "name": match[1], "value": int(match[2])})
                result.extend({**location, "kind": "implementation_call", "call": name}
                              for name in dict.fromkeys(CALL.findall(statement)))
    return result[:64]


def _header_context(patch):
    """Keep the function spelling in the official diff header, including its receiver when supplied."""
    result = []
    for line in patch.splitlines():
        hunk = HUNK.match(line)
        if hunk and (symbol := HEADER_FUNCTION.match(hunk[2].strip())):
            item = {"hunk_start_line": int(hunk[1]), "function": symbol[2]}
            if symbol[1] is not None:
                item["receiver_spelling"] = symbol[1]
            result.append(item)
    return result[:64]


def _message_excerpt(doc, selector):
    """Locate one bounded sentence in the verified commit metadata, without importing its body."""
    keys = {"paragraph", "sentence"}
    require(isinstance(selector, dict) and set(selector) in (keys, keys | {"start_word", "end_word"}) and
            all(type(i) is int and 0 <= i < 512 for i in selector.values()), "Invalid commit excerpt location")
    commit = doc.get("commit")
    message = commit.get("message") if isinstance(commit, dict) else None
    require(isinstance(message, str), "Missing commit message")
    paragraphs = re.split(r"\n\s*\n", message.replace("\r\n", "\n").strip())
    i, j = selector["paragraph"], selector["sentence"]
    require(i < len(paragraphs), "Commit paragraph is out of bounds")
    sentences = re.split(r"(?<=[.!?])\s+", " ".join(paragraphs[i].split()))
    require(j < len(sentences), "Commit sentence does not exist")
    selected = sentences[j]
    if "start_word" in selector:
        words = selected.split()
        start, end = selector["start_word"], selector["end_word"]
        require(0 <= start < end <= len(words), "Commit excerpt word range is out of bounds")
        selected = " ".join(words[start:end])
    require(1 <= len(selected) <= 500, "Commit excerpt is missing or too long")
    return {"location": dict(selector), "text": selected}


def commit_projection(doc, response, repo, revision, *, include_header_context=False, include_result_context=False,
                      include_fix_references=False, include_contract=False, include_field_guards=False,
                      include_output_assertions=False, message_sentence=None, include_test_configuration=False):
    url = f"https://{repo}/commit/{revision}"
    require(isinstance(doc, dict) and doc.get("sha") == revision and doc.get("html_url") == url
            and isinstance(doc.get("files"), list), "Fix commit does not match the official repository and revision")
    files = []
    for changed in doc["files"]:
        path = changed.get("filename", "")
        if (not re.fullmatch(GO_PATH, path, re.ASCII) or set(path.split("/")) & {".", ".."}
                or not re.fullmatch(SHA1, changed.get("sha", ""))):
            continue
        patch = changed.get("patch")
        if isinstance(patch, str) and len(patch) <= 160000:
            observations = _observations(path, patch, include_result_context, include_contract, include_field_guards,
                                           include_output_assertions, include_test_configuration)
            headers = _header_context(patch) if include_header_context else []
            if observations or headers:
                record = {"path": path, "blob_sha": changed["sha"], "observations": observations}
                if headers:
                    record["hunk_context"] = headers
                files.append(record)
    require(not include_result_context or include_header_context, "Result observations require fix hunk context")
    require(not include_fix_references or include_result_context, "Fix references require result context")
    require(not include_contract or include_fix_references, "Contract excerpts require fix references")
    require(not include_field_guards or include_contract, "Field-guard observations require contract excerpts")
    require(not include_output_assertions or include_field_guards, "Output assertions require field-guard format")
    require(message_sentence is None or include_output_assertions, "Commit excerpts require the output-assertion format")
    require(not include_test_configuration or include_output_assertions and message_sentence is None,
            "Configuration observations require output observations without a message override")
    version = next(str(i) for i, present in ((9, include_test_configuration), (8, message_sentence is not None), (7, include_output_assertions), (6, include_field_guards), (5, include_contract), (4, include_fix_references),
                   (3, include_result_context), (2, include_header_context), (1, True)) if present)
    result = {"format": "postsca-go-fix-excerpts/" + version, "commit": revision, "repository": repo,
              "response_sha256": sha(response), "files": files[:32]}
    if include_fix_references:
        # Keep only explicit, standalone Fixes records from the signed-off commit metadata.
        info = doc.get("commit", {})
        msg = info.get("message", "") if isinstance(info, dict) else ""
        if isinstance(msg, str):
            result["fixes"] = list(dict.fromkeys(re.findall(
                r"(?m)^Fixes (CVE-\d{4}-\d{4,}|[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+#\d+)\.?\r?$", msg)))[:64]
    if message_sentence is not None:
        result["commit_excerpt"] = _message_excerpt(doc, message_sentence)
    return result


def projection_pointers(data):
    """Expose only file names and recomputed observations to model context."""
    pointers = []
    for i, file in enumerate(data["files"]):
        pointers.append(f"/files/{i}/path")
        pointers.extend(f"/files/{i}/observations/{j}" for j in range(len(file["observations"])))
        pointers.extend(f"/files/{i}/hunk_context/{j}" for j in range(len(file.get("hunk_context", []))))
    pointers.extend(f"/fixes/{i}" for i in range(len(data.get("fixes", []))))
    if "commit_excerpt" in data:
        pointers.append("/commit_excerpt/text")
    return pointers
