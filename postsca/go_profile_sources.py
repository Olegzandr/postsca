"""Bounded, offline-replayable evidence for a Go module and its security advisory."""
from collections.abc import Iterable
from datetime import datetime, timezone
from functools import lru_cache
from http.client import HTTPException
from html import unescape
import json
from pathlib import Path
import re
import tempfile
from urllib.parse import quote, urlsplit
from urllib.request import HTTPRedirectHandler, Request, build_opener

from .admission_validation import date_time
from . import advisory_ids
from .evidence_validation import local_path, pointer_value, require, sha, strict_json
from .go_fix_sources import commit_projection, projection_pointers
from .go_release_sources import release_build_header, release_declarations, release_excerpt
from .profile_pipeline_validation import write_json

GO = advisory_ids.GO.pattern
CVE = advisory_ids.CVE.pattern
GHSA = advisory_ids.GHSA.pattern
GO_INDEX = "https://vuln.go.dev/index/vulns.json"
CVE_API = "https://cveawg.mitre.org/api/cve/"
GHSA_API = "https://api.github.com/advisories/"
GO_API = "https://vuln.go.dev/ID/"
MAX_BYTES = 2 * 1024 * 1024
MAX_UPSTREAM = 8
MANIFEST = "package-manifest.json"
LEGACY_FORMAT = "postsca-go-sources/1"
RELEASE_FORMAT = "postsca-go-sources/2"
FIX_FORMAT = "postsca-go-sources/3"
CNA_FORMAT = "postsca-go-sources/4"
REPOSITORY_FORMAT = "postsca-go-sources/5"
FORMAT = "postsca-go-sources/6"
EXCERPT_FORMAT = "postsca-go-sources/7"
REPOSITORY_FORMATS = (REPOSITORY_FORMAT, FORMAT, EXCERPT_FORMAT)


class _NoRedirect(HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


def _fetch(url):
    """Only called with generated API URLs. Redirects never widen that set."""
    req = Request(url, headers={"User-Agent": "postsca-go-profile/1", "Accept": "application/json"})
    limit = 16 * MAX_BYTES if url == GO_INDEX else MAX_BYTES
    try:
        with build_opener(_NoRedirect()).open(req, timeout=10) as response:
            raw = response.read(limit + 1)
    except HTTPException as exc:
        raise ValueError(f"Incomplete HTTP exchange for {url}: {exc}") from exc
    require(len(raw) <= limit, "Source response is too large")
    return raw


def _objects(items):
    return [v for v in items if isinstance(v, dict)] if isinstance(items, list) else []


def _ids(items, pattern):
    if not isinstance(items, Iterable) or isinstance(items, (str, bytes, dict)):
        return set()
    clean = (_key(x) for x in items if isinstance(x, str))
    return {x for x in clean if re.fullmatch(pattern, x)}


def _key(alias):
    return advisory_ids.canonical_id(alias) or ""


def source_target(identifier, component):
    """Preserve the shape of already frozen CVE packages."""
    require(isinstance(identifier, str) and isinstance(component, str) and component.strip(), "Invalid source target")
    identifier = _key(identifier)
    _record_url(identifier)
    field = "cve" if re.fullmatch(CVE, identifier) else "id"
    return {field: identifier, "ecosystem": "Go", "component": component}


def _record_url(identifier):
    if re.fullmatch(CVE, identifier):
        return CVE_API + identifier
    if re.fullmatch(GO, identifier):
        return GO_API + identifier + ".json"
    require(re.fullmatch(GHSA, identifier), "Invalid Go advisory identifier")
    return GHSA_API + identifier


def _cves(document, identifier):
    if re.fullmatch(GO, identifier):
        require(document.get("id") == identifier and not document.get("withdrawn"), "Unusable Go record")
        aliases = document.get("aliases", [])
        require(isinstance(aliases, list) and all(isinstance(a, str) for a in aliases), "Invalid Go aliases")
        cves = [a for a in aliases if a.upper().startswith("CVE-")]
    else:
        require(document.get("ghsa_id") == identifier and not document.get("withdrawn_at")
                and document.get("type") != "malware", "Unusable GHSA record")
        identifiers = document.get("identifiers", [])
        require(isinstance(identifiers, list) and all(isinstance(r, dict) for r in identifiers),
                "Invalid GHSA identifiers")
        cves = [r.get("value") for r in identifiers if r.get("type") == "CVE"]
        if document.get("cve_id") is not None:
            cves.append(document["cve_id"])
    require(all(isinstance(value, str) and re.fullmatch(CVE, _key(value)) for value in cves), "Invalid CVE alias")
    return {_key(value) for value in cves}


def resolve_cve_alias(alias, component=None):
    """Prefer an assigned CVE; otherwise retain an independently verifiable native ID."""
    identifier = _key(alias)
    require(re.fullmatch(GO, identifier) or re.fullmatch(GHSA, identifier), "Unknown alias format")

    def lookup(key):
        record = strict_json(_fetch(_record_url(key)))
        require(isinstance(record, dict), "Invalid advisory response")
        ids = _cves(record, key)
        require(len(ids) <= 1, f"No unique CVE in {key}")
        primary = next(iter(ids), key)
        if component is not None:
            _registry_fields(key, record, primary, component)
        return record, primary

    try:
        record, primary = lookup(identifier)
        if primary == identifier and re.fullmatch(GO, identifier):
            siblings = _ids(record.get("aliases", []), GHSA)
            if len(siblings) == 1:
                _, primary = lookup(next(iter(siblings)))
        return primary
    except (OSError, ValueError) as exc:
        raise ValueError(f"Cannot resolve {identifier}: {exc}") from exc


@lru_cache(maxsize=1)
def _go_index():
    # The CLI can process many findings in one invocation. Download the index once.
    entries = strict_json(_fetch(GO_INDEX))
    require(isinstance(entries, list), "Invalid Go vulnerability index")
    by_alias = {}
    for entry in _objects(entries):
        identifier = entry.get("id")
        if isinstance(identifier, str) and re.fullmatch(GO, identifier):
            for alias in _ids(entry.get("aliases", []), f"(?:{CVE}|{GHSA})"):
                by_alias.setdefault(alias, []).append(identifier)
    return by_alias


def _registry_fields(identifier, doc, cve, component, *, confirmed_ghsas=()):
    """Choose attributable fields directly from the archived registry response."""
    require(isinstance(doc, dict), "Registry record is not an object")
    aliases, locations, refs = set(), [], []
    confirmed = False
    repository = None
    if re.fullmatch(CVE, identifier):
        require(identifier == cve, "Unexpected CVE record for the requested advisory")
        meta = doc.get("cveMetadata", {})
        require(meta.get("cveId") == cve and meta.get("state") in ("PUBLISHED", "REJECTED"), "CVE identity/status mismatch")
        cna = doc["containers"]["cna"]
        base = "/containers/cna"
        locations = ["/cveMetadata/cveId", "/cveMetadata/state"]
        if meta["state"] == "REJECTED":
            locations += [f"{base}/rejectedReasons/{i}/value" for i, row in enumerate(cna.get("rejectedReasons", []))
                          if row.get("lang", "").startswith("en")]
            return locations, False, aliases, [], None
        if "title" in cna:
            locations.append(base + "/title")
        locations += [f"{base}/descriptions/{i}/value" for i, row in enumerate(cna.get("descriptions", []))
                      if row.get("lang", "").startswith("en")]
        for i, item in enumerate(cna.get("affected", [])):
            if (item.get("packageName") == component and
                    item.get("collectionURL", "").rstrip("/") in {"https://pkg.go.dev", "https://proxy.golang.org"}):
                confirmed = True
                locations += [f"{base}/affected/{i}/{k}" for k in ("packageName", "collectionURL", "versions") if k in item]
        refs = [r.get("url") for r in _objects(cna.get("references"))
                if not {"exploit", "third-party-advisory"}.intersection(r.get("tags", []))]
    elif re.fullmatch(GO, identifier):
        ids = _cves(doc, identifier)
        github = _ids(doc.get("aliases", []), GHSA)
        if re.fullmatch(CVE, cve):
            bridged = not ids and len(github) == 1 and github.issubset(confirmed_ghsas)
            require(cve in ids or bridged, "Go record does not identify the requested CVE")
            if ids == {cve} or bridged:
                aliases = {identifier} | github
        else:
            require(not ids and (identifier == cve or github == {cve}),
                    "Go record does not identify the requested standalone advisory")
            if identifier != cve:
                aliases = {identifier}
        locations = ["/id"] + ["/" + k for k in ("aliases", "summary", "details") if k in doc]
        for i, item in enumerate(doc.get("affected", [])):
            package = item.get("package", {})
            if package.get("ecosystem") == "Go" and package.get("name") == component:
                confirmed = True
                locations += [f"/affected/{i}/{k}" for k in ("package", "ranges", "versions") if k in item]
                if "imports" in item.get("ecosystem_specific", {}):
                    imports_path = f"/affected/{i}/ecosystem_specific/imports"
                    locations.append(imports_path)
                    if not re.fullmatch(CVE, cve):
                        for j, entry in enumerate(item["ecosystem_specific"]["imports"]):
                            if isinstance(entry, dict) and isinstance(entry.get("path"), str):
                                locations.append(f"{imports_path}/{j}/path")
        require(confirmed, "Go record does not cover the exact module")
        refs = [r.get("url") for r in _objects(doc.get("references")) if r.get("type") != "EVIDENCE"]
    else:
        ids = _cves(doc, identifier)
        require(re.fullmatch(GHSA, identifier) and (cve in ids or (not ids and cve == identifier)),
                "GHSA identity mismatch")
        locations = ["/ghsa_id"] + ["/" + k for k in ("cve_id", "summary", "description") if doc.get(k)]
        for i, item in enumerate(doc.get("vulnerabilities", [])):
            package = item.get("package", {})
            if package.get("ecosystem") == "go" and package.get("name") == component:
                confirmed = True
                locations += [f"/vulnerabilities/{i}/{k}" for k in
                              ("package", "vulnerable_version_range", "first_patched_version", "vulnerable_functions")
                              if item.get(k)]
        require(confirmed, "GHSA does not cover the exact Go module")
        if ids == {cve}:
            aliases = {identifier}
        refs = doc.get("references", [])
        repository = doc.get("source_code_location")
    return locations, confirmed, aliases, [r for r in refs if isinstance(r, str)], repository


def _repo(component):
    parts = component.split("/")
    if len(parts) >= 3 and parts[0] in ("github.com", "gitlab.com"):
        return "/".join(parts[:3])
    if component.startswith("golang.org/x/") and len(parts) >= 3:
        return "github.com/golang/" + parts[2]
    if component in ("stdlib", "toolchain"):
        return "github.com/golang/go"
    if parts[0] == "gopkg.in" and len(parts) >= 2:
        match = re.fullmatch(r"(?:([A-Za-z0-9_-]+)/)?([A-Za-z0-9_-]+)\.v\d+(?:-unstable)?", "/".join(parts[1:]))
        if match:
            owner, name = match.groups()
            return "github.com/" + (owner or "go-" + name) + "/" + name
    return None


def _repo_url(url):
    if isinstance(url, str) and re.fullmatch(r"https://(?:github\.com|gitlab\.com)/[\w.-]+/[\w.-]+/?", url, re.ASCII):
        return url[8:].rstrip("/").removesuffix(".git")
    return None


def _linked_repository_advisory(record, identifier, links):
    repository = _repo_url(record.get("source_code_location"))
    if not repository or not repository.startswith("github.com/"):
        return None
    url = f"https://{repository}/security/advisories/{identifier}"
    expected_api = f"https://api.github.com/repos/{repository.split('/', 1)[1]}/security-advisories/{identifier}"
    if url in links and record.get("repository_advisory_url") == expected_api:
        return url, (expected_api, "advisory", None)
    return None


def _go_repository(component):
    if component in ("stdlib", "toolchain"):
        return "go"
    match = re.fullmatch(r"golang\.org/x/([a-z][a-z0-9-]*)(?:/.*)?", component)
    return match[1] if match else None


def _developer(url, repos, component):
    # Only direct registry links authorize upstream metadata.
    go_repo = _go_repository(component)
    if go_repo:
        if match := re.fullmatch(r"https://go\.dev/cl/([1-9][0-9]*)", url):
            return "https://go-review.googlesource.com/changes/" + match[1], "fix", None
        if match := re.fullmatch(r"https://go\.googlesource\.com/([a-z0-9-]+)/\+/([a-f0-9]{40})", url):
            if match[1] == go_repo:
                return url + "?format=JSON", "fix", match[2]
        if match := re.fullmatch(r"https://go\.dev/issue/([1-9][0-9]*)", url):
            return "https://api.github.com/repos/golang/go/issues/" + match[1], "advisory", None
    pattern = (r"https://(github\.com|gitlab\.com)/([A-Za-z0-9_.-]+)/([A-Za-z0-9_.-]+)/"
               r"(?:-/)?(commit|releases/tag|releases|issues|pull|security/advisories)/([A-Za-z0-9_.-]+)")
    match = re.fullmatch(pattern, url)
    if not match:
        return None
    host, owner, repo, kind, key = match.groups()
    if f"{host}/{owner}/{repo}".lower() not in repos or any(s in (".", "..") for s in (owner, repo, key)):
        return None
    if host == "gitlab.com":
        base = "https://gitlab.com/api/v4/projects/" + quote(owner + "/" + repo, safe="") + "/"
        if kind == "commit" and re.fullmatch(r"[0-9a-f]{40}", key):
            return base + "repository/commits/" + key, "fix", key
        if kind == "releases":
            return base + "releases/" + key, "documentation", None
        return None
    base = f"https://api.github.com/repos/{owner}/{repo}/"
    if kind == "commit" and re.fullmatch(r"[0-9a-f]{40}", key):
        return base + "git/commits/" + key, "fix", key
    if kind == "releases/tag":
        return base + "git/ref/tags/" + key, "documentation", None
    if kind in ("issues", "pull") and key.isdecimal():
        return base + "issues/" + key, "advisory", None
    if kind == "security/advisories" and re.fullmatch(GHSA, key):
        return base + "security-advisories/" + key, "advisory", None
    return None


def _document(raw, url):
    if urlsplit(url).hostname in ("go.googlesource.com", "go-review.googlesource.com"):
        raw = raw.removeprefix(b")]}'\n")
    return strict_json(raw)


def _developer_fields(url, data, revision, cve, component):
    require(isinstance(data, dict), "Invalid developer record")
    if url.startswith("https://go-review.googlesource.com/"):
        require(str(data.get("_number")) == urlsplit(url).path.rsplit("/", 1)[1] and data.get("project") == _go_repository(component),
                "Go CL does not match the requested project")
        keys = ("project", "_number", "subject", "status")
    elif revision:
        require(data.get("sha", data.get("id", data.get("commit"))) == revision, "Commit revision mismatch")
        keys = ("sha", "id", "commit", "title", "message")
    elif "/git/ref/tags/" in url:
        require(data.get("ref") == "refs/tags/" + url.rsplit("/", 1)[1], "Release tag mismatch")
        keys = ("ref", "object")
    elif "/issues/" in url:
        require(data.get("author_association") in ("OWNER", "MEMBER", "COLLABORATOR")
                and str(data.get("number")) == url.rsplit("/", 1)[1], "Issue is not a matching maintainer publication")
        keys = ("title", "body", "number")
    elif "/security-advisories/" in url:
        ghsa = url.rsplit("/", 1)[1]
        ids = _cves(data, ghsa)
        require(cve in ids or (not ids and cve == ghsa), "Repository advisory identity mismatch")
        keys = ("summary", "description", "ghsa_id", "cve_id")
    else:
        require(data.get("tag_name") == url.rsplit("/", 1)[1], "Release identity mismatch")
        keys = ("name", "tag_name", "description")
    return ["/" + k for k in keys if data.get(k)]


def _fragments(source_id, data, pointers):
    result = []
    for index, pointer in enumerate(pointers):
        value = pointer_value(data, pointer)
        text = value if isinstance(value, str) else json.dumps(value, ensure_ascii=False, sort_keys=True)
        if not text or len(text) > 12000 or re.search(
                r"(?im)^\s*(?:\x60{3}|~{3}|#{0,6}\s*(?:proof.of.concept|exploit(?:ation)? steps|steps to reproduce|poc)\b)", text):
            continue
        result.append({"id": f"{source_id}.{index + 1}", "source_id": source_id, "locator": pointer,
                       "text": text, "sha256": sha(text.encode("utf-8"))})
    return result


def published_version_card(raw, *, include_remediation=False, include_publication=False, include_paths=False):
    """Read the three labeled fields of a single-package GitHub maintainer advisory."""
    html = raw.decode("utf-8")
    packages = re.findall(r'<span class="f4 color-fg-default text-bold">([^<>]+)</span>', html)
    require(len(packages) == 1, "Expected a single-package GitHub advisory")
    card = {"package":unescape(packages[0]).strip()}
    if include_publication:
        authors = re.findall(r'<a class="author [^"]*"[^>]* href="/([\w-]+)">\1</a>\s+published\s+'
                             r'<span class="text-bold user-select-contain">(' + GHSA + r')</span>', html)
        require(len(authors) == 1, "Expected one identified repository advisory publisher")
        card["publisher"], card["advisory_id"] = authors[0]
    for label, key in (("Affected versions", "affected"), ("Patched versions", "patched")):
        values = re.findall(r'<h2 [^>]+>' + label + r'</h2>\s*<div class="f4 color-fg-default"\s*>([^<>]+)</div>', html)
        require(len(values) == 1, "Expected one published version field: " + label)
        value = unescape(values[0]).strip()
        require(re.fullmatch(r"[v0-9., <>=|+-]{1,160}", value), "Unrecognized published version field")
        card[key] = value
    if include_remediation:
        bodies = html.split('class="markdown-body comment-body p-0"')
        require(len(bodies) == 2, "Expected a repository advisory body")
        sections = re.findall(r'<h[2-4] dir="auto">Remediation</h[2-4]>(.*?)(?=</div>|<h[1-6]\b)', bodies[1], re.S)
        require(len(sections) == 1, "Expected one published remediation section")
        body = re.sub(r"<pre\b[^>]*>.*?</pre>", "", sections[0], flags=re.S)
        notes = []
        for item in re.finditer(r"<(p|li)\b[^>]*>(.*?)</\1>", body, re.S):
            text = " ".join(unescape(re.sub(r"<[^>]*>", "", item[2])).split())
            if 0 < len(text) <= 480:
                notes.append(text)
        require(0 < len(notes) <= 24, "Invalid remediation section")
        card["remediation"] = notes
    if include_paths:
        sections = html.split('class="markdown-body comment-body p-0"')
        require(len(sections) == 2, "Missing advisory body")
        # Preserve only short, numbered route titles. Do not copy examples or section bodies.
        titles = []
        for heading in re.findall(r'<h[2-4] dir="auto">(.{1,160}?)</h[2-4]>', sections[1]):
            title = unescape(re.sub(r'<code class="notranslate">|</code>', "", heading))
            if re.fullmatch(r"path [1-9][0-9]?\. [A-Za-z][A-Za-z0-9_ .()]{1,75}", title, re.I):
                titles.append(title)
        require(0 < len(titles) <= 12, "No bounded published path titles")
        card["documented_paths"] = titles
    return card


def _advisory_exclusion_fragments(source_id, description):
    """Recover declarative unaffected scope from a verified developer advisory."""
    if not isinstance(description, str) or len(description) > 12000:
        return []
    eligible = False
    fence = None
    result = []
    for number, line in enumerate(description.splitlines(), 1):
        marker = re.match(r"^\s*(`{3,}|~{3,})(.*)$", line)
        if fence is not None:
            if marker and marker[1].startswith(fence) and not marker[2].strip():
                fence = None
            continue
        if marker:
            fence = marker[1]
            continue
        if heading := re.match(r"^#{1,6}\s+(.+?)\s*#*\s*$", line):
            eligible = heading[1].casefold() == "not affected"
            continue
        if not eligible or not re.search(r"\b(?:not affected|unaffected)\b", line, re.I):
            continue
        text = line.strip()
        if len(text) > 450 or not text.endswith(".") or re.search(
                r"\be\.g\.|\b(?:for example|to reproduce|steps?|payload)\b"
                r"|^(?:run|try|send|execute|type)\b|[<>|;&]", text, re.I):
            continue
        result.append({"id": f"{source_id}.unaffected.{number}", "source_id": source_id,
                       "locator": f"/description/unaffected-line/{number}",
                       "text": text, "sha256": sha(text.encode("utf-8"))})
    return result


def _commit_call_mentions(source_id, message):
    """Cite only lexical Go selectors in a maintainer's fenced example, never its arguments."""
    if not isinstance(message, str) or len(message) > 12000:
        return []
    result, seen = [], set()
    call = re.compile(r"^[ \t]*(?:[A-Za-z_]\w*[ \t]*:?=[ \t]*)?"
                      r"([A-Za-z_]\w{0,63}\.[A-Z]\w{0,63})[ \t]*\(", re.M | re.ASCII)
    for block in re.finditer(r"(?ms)^[ \t]*`{3}go[ \t]*\r?\n(.*?)^[ \t]*`{3}[ \t]*\r?$", message):
        # Avoid matching the contents of multiline strings or comments as Go.
        if any(line.count("`") % 2 for line in block[1].splitlines()) or "/*" in block[1]:
            continue
        for match in call.finditer(block[1]):
            name = match[1]
            if name in seen or len(result) >= 16:
                continue
            seen.add(name)
            start = block.start(1) + match.start(1)
            result.append({"id": f"{source_id}.call{len(result) + 1}", "source_id": source_id,
                           "locator": f"/message#char={start},{start + len(name)}",
                           "text": name, "sha256": sha(name.encode("ascii"))})
    return result


def _source_id(identifier):
    return identifier.lower().replace("-", "_")


def _bounded_read(path, limit):
    with path.open("rb") as stream:
        raw = stream.read(limit + 1)
    require(len(raw) <= limit, "Evidence file is too large")
    return raw


def _commit_source(row, data, component):
    """An immutable first-party commit named by the advisory or by its merged Go CL."""
    if row["kind"] != "fix":
        return None
    if row["url"].startswith("https://github.com/"):
        rev = row["revision"]
        if rev and re.fullmatch(r"[a-f0-9]{40}", rev):
            return row["url"][8:].split("/commit/", 1)[0], rev
    if row["url"].startswith("https://go.googlesource.com/") and row["revision"]:
        return _repo(component), row["revision"]
    if row["url"].startswith("https://go.dev/cl/") and data.get("status") == "MERGED":
        rev = data.get("current_revision")
        if isinstance(rev, str) and re.fullmatch(r"[a-f0-9]{40}", rev):
            return _repo(component), rev
    return None


def _fix_urls(repo, revision):
    path = repo.removeprefix("github.com/")
    return f"https://{repo}/commit/{revision}", f"https://api.github.com/repos/{path}/commits/{revision}"


def add_fix_excerpts(package, rows, gaps, component):
    """Enrich a new snapshot in place; keep earlier frozen packages intact."""
    handled = set()
    for row in list(rows):
        if not row["id"].startswith("upstream_") or row["kind"] != "fix":
            continue
        try:
            file = local_path(row["path"], package)
            data = _document(file.read_bytes(), row["fetch_url"])
            if row["url"].startswith("https://go.dev/cl/") and not data.get("current_revision"):
                detail_url = row["fetch_url"] + "?o=CURRENT_REVISION"
                raw = _fetch(detail_url)
                data = _document(raw, detail_url)
                _developer_fields(detail_url, data, None, None, component)
                now = datetime.now(timezone.utc).isoformat()
                row.update(fetch_url=detail_url, retrieved_at=now, retrieved_on=now[:10], sha256=sha(raw))
                file.write_bytes(raw)
            commit = _commit_source(row, data, component)
            if not commit:
                gaps.append(f"No supported immutable diff endpoint for developer reference {row['url']}")
                continue
            if commit in handled:
                continue
            public, endpoint = _fix_urls(*commit)
            raw = _fetch(endpoint)
            snapshot = commit_projection(strict_json(raw), raw, *commit, include_header_context=True,
                                         include_result_context=True, include_fix_references=True, include_contract=True,
                                         include_field_guards=True, include_output_assertions=True,
                                         include_test_configuration=True)
            if not snapshot["files"]:
                gaps.append(f"No supported Go implementation or regression assertion extracted from {public}")
                continue
            sid = "fix_" + row["id"]
            path = f"originals/{sid}.json"
            out = Path(package) / path
            write_json(out, snapshot)
            verification = Path(package) / ".verification"
            verification.mkdir(exist_ok=True)
            (verification / f"{sid}.json").write_bytes(raw)
            now = datetime.now(timezone.utc).isoformat()
            rows.append({"id": sid, "url": public, "fetch_url": endpoint, "revision": commit[1], "kind": "fix",
                         "path": path, "sha256": sha(out.read_bytes()), "retrieved_at": now, "retrieved_on": now[:10]})
            handled.add(commit)
        except (ValueError, OSError, KeyError, TypeError, AttributeError) as exc:
            gaps.append(f"Go fix evidence for {row['url']}: {exc}")


def _published_revision(data, component, url, commits, fragments):
    """Validate a Go-proxy mapping for a fixed version cited by the registry and an official fix commit."""
    origin = data.get("Origin") if isinstance(data, dict) else None
    require(isinstance(origin, dict) and origin.get("VCS") == "git", "Go publication needs an explicit git origin")
    revision = origin.get("Hash")
    repo = _repo(component)
    allowed_origins = {"https://" + repo} if repo else set()
    if (go_repo := _go_repository(component)):
        allowed_origins.add("https://go.googlesource.com/" + go_repo)
    require(isinstance(revision, str) and re.fullmatch(r"[0-9a-f]{40}", revision)
            and isinstance(origin.get("URL"), str) and origin["URL"] in allowed_origins and (repo, revision) in commits.values(),
            "Go publication must point to the exact verified upstream commit")
    versions = set()
    for field in fragments:
        if field["locator"].endswith("/first_patched_version"):
            versions.add("v" + field["text"].removeprefix("v"))
        elif re.fullmatch(r"/affected/\d+/ranges", field["locator"]):
            for interval in strict_json(field["text"].encode()):
                if interval.get("type") == "SEMVER":
                    versions.update("v" + e["fixed"].removeprefix("v") for e in interval.get("events", [])
                                    if isinstance(e.get("fixed"), str))
    tag, stamp = data.get("Version"), data.get("Time")
    require(isinstance(tag, str) and tag in versions and isinstance(stamp, str) and date_time(stamp),
            "Go publication does not establish a registry-cited fixed version")
    module_path = re.sub(r"[A-Z]", lambda m: "!" + m[0].lower(), component)
    base = f"https://proxy.golang.org/{module_path}/@v/"
    require(url in {base + s + ".info" for s in (tag, revision[:12], revision)}, "Unexpected Go publication URL")
    if "Ref" in origin:
        require(origin["Ref"] == "refs/tags/" + tag, "Mismatched Go publication tag")
    else:
        pseudo = re.search(r"-(\d{14})-([0-9a-f]{12})$", tag)
        require(pseudo and pseudo[2] == revision[:12] and
                datetime.fromisoformat(stamp.replace("Z", "+00:00")).astimezone(timezone.utc).strftime("%Y%m%d%H%M%S") == pseudo[1],
                "Go pseudo-version differs from the published commit/time")
    return revision, ["/Version", "/Time", "/Origin/URL", "/Origin/Hash"] + (["/Origin/Ref"] if "Ref" in origin else [])


def _related_go_record(data, identifier, target, component):
    """A separate GoDB entry may clarify scope when its own wording explicitly identifies this target."""
    require(isinstance(data, dict) and data.get("id") == identifier and re.fullmatch(GO, identifier)
            and identifier != target and target not in data.get("aliases", []), "Expected a separate official Go record")
    details = data.get("details")
    require(isinstance(details, str) and re.search(r"(?<![A-Za-z0-9-])" + re.escape(target) + r"(?![A-Za-z0-9-])", details),
            "Related publication must explicitly identify the target advisory in its own description")
    packages = [f"/affected/{i}/package" for i, affected in enumerate(data.get("affected", []))
                if affected.get("package", {}).get("ecosystem") == "Go" and affected["package"].get("name") == component]
    require(packages, "Related publication must cover the exact Go module")
    issue_refs = {r["url"] for r in _objects(data.get("references"))
                  if isinstance(r.get("url"), str) and re.fullmatch(r"https://go\.dev/issue/[1-9]\d*", r["url"])}
    # Do not expose the related record's aliases, ranges or affected-symbol lists as claims about the target.
    return ["/id", "/details", *packages], issue_refs


def _assemble(directory, cve, component, rows, gaps, *, format_version=FORMAT):
    """Recheck hashes, target identity, direct-link provenance and every fragment offline."""
    aliases, repos, references, fragments, sources, seen = set(), set(), set(), [], [], set()
    linked_advisories = {}
    declared_repos = set()
    confirmed_imports = set()
    cna_packages = set()
    supports_fix_sources = format_version in (FIX_FORMAT, CNA_FORMAT, *REPOSITORY_FORMATS)
    supports_cna_packages = format_version in (CNA_FORMAT, *REPOSITORY_FORMATS)
    confirmed_ghsas = set()
    direct = _repo(component)
    if direct:
        repos.add(direct.lower())
    confirmed = False
    rejected = False
    commits = {}
    related_issues = set()
    for row in sorted(rows, key=lambda item: (item["id"].startswith(("release_excerpt_", "maintainer_card_")), item["id"].startswith("release_notes_"),
                                             item["id"].startswith("build_scope_"), item["id"].startswith("context_issue_"),
                                             item["id"].startswith("context_go_"),
                                             item["id"].startswith("fix_upstream_"),
                                             item["id"] == "go_release" or item["id"].startswith("go_publication_"),
                                             item["id"].startswith("upstream_"),
                                             supports_cna_packages and item.get("record") == cve and
                                             bool(re.fullmatch(CVE, cve)),
                                             format_version in REPOSITORY_FORMATS and bool(re.fullmatch(GO, item.get("record", ""))))):
        sid, url, path = row["id"], row["url"], row["path"]
        require(isinstance(sid, str) and re.fullmatch(r"[a-z][a-z0-9_]*", sid) and sid not in seen,
                "Duplicate or invalid source id")
        seen.add(sid)
        require(path == f"originals/{sid}.json" and date_time(row["retrieved_at"]), "Invalid source path or date")
        raw = _bounded_read(local_path(path, directory), MAX_BYTES)
        require(row["sha256"] == sha(raw), f"Source hash differs: {sid}")
        upstream = sid.startswith("upstream_")
        fields = {"id", "url", "fetch_url", "path", "sha256", "kind", "retrieved_at", "retrieved_on", "revision"}
        fix = sid.startswith("fix_upstream_")
        publication = bool(re.fullmatch(r"go_publication_\d+", sid))
        context_issue = bool(re.fullmatch(r"context_issue_\d+", sid))
        context_record = sid.startswith("context_go_")
        build_scope = re.fullmatch(r"build_scope_[1-9]\d*", sid)
        release_notes = re.fullmatch(r"release_notes_(upstream_[1-9]\d*)", sid)
        excerpt = re.fullmatch(r"release_excerpt_[1-9]\d*", sid)
        card = re.fullmatch(r"maintainer_card_[1-9]\d*", sid)
        require(set(row) == (fields if upstream or fix or publication or context_issue or build_scope or release_notes or excerpt or card or sid == "go_release" else fields | {"record"}),
                "Unexpected source fields")
        if card:
            require(format_version == EXCERPT_FORMAT and confirmed and url in references
                    and url.rsplit("/", 1)[-1] in (aliases | {cve})
                    and re.fullmatch(r"https://github\.com/[\w.-]+/[\w.-]+/security/advisories/" + GHSA, url),
                    "Unverified maintainer advisory link")
            data = strict_json(raw)
            primary = _bounded_read(local_path(f".verification/{sid}.html", directory), MAX_BYTES)
            require(data == published_version_card(primary, include_remediation="remediation" in data,
                                                   include_publication="publisher" in data,
                                                   include_paths="documented_paths" in data) and
                    ("advisory_id" not in data or data["advisory_id"] == url.rsplit("/", 1)[-1]) and
                    (data["package"] == component or data["package"] in confirmed_imports),
                    "Published advisory package or versions differ")
            fetch_url, kind, revision = url, "advisory", None
            pointers = ["/package", "/affected", "/patched"]
            if "publisher" in data:
                pointers.extend(["/publisher", "/advisory_id"])
            pointers.extend(f"/remediation/{i}" for i in range(len(data.get("remediation", []))))
            pointers.extend(f"/documented_paths/{i}" for i in range(len(data.get("documented_paths", []))))
        elif excerpt:
            require(format_version == EXCERPT_FORMAT and confirmed, "Release excerpt needs a confirmed exact module")
            revision = row["revision"]
            data = strict_json(raw)
            archive_hash = data["archive_sha256"]
            require(isinstance(archive_hash, str) and re.fullmatch(r"[a-f0-9]{64}", archive_hash),
                    "Invalid release archive digest")
            archive = _bounded_read(local_path(f".verification/{archive_hash}.zip", directory), 16 * MAX_BYTES)
            require(data == release_excerpt(archive, component, revision, data["file"], data["spans"]),
                    "Release excerpt differs from the original module archive")
            fetch_url = f"https://proxy.golang.org/{component}/@v/{revision}.zip"
            require(url == fetch_url, "Release excerpt must identify the exact Go proxy module and version")
            kind = "documentation"
            pointers = [f"/excerpts/{i}" for i in range(len(data["excerpts"]))]
        elif release_notes:
            tag_source = next((item for item in sources if item["id"] == release_notes[1]), None)
            require(format_version in (FORMAT, EXCERPT_FORMAT) and tag_source is not None and tag_source["url"] == url,
                    "Release notes require a previously verified upstream link to the same tag")
            endpoint = tag_source["fetch_url"]
            require(endpoint.startswith("https://api.github.com/repos/") and "/git/ref/tags/" in endpoint,
                    "Release notes require a verified GitHub tag")
            fetch_url, kind, revision = endpoint.replace("/git/ref/tags/", "/releases/tags/", 1), "documentation", None
            data = strict_json(raw)
            require(isinstance(data, dict) and data.get("html_url") == url
                    and data.get("tag_name") == endpoint.rsplit("/", 1)[1] and data.get("draft") is False
                    and isinstance(data.get("body"), str),
                    "Release notes do not match the published repository tag")
            pointers = ["/tag_name", "/body"]
        elif build_scope:
            require(format_version in REPOSITORY_FORMATS and confirmed, "Build constraints require a confirmed component")
            data = strict_json(raw)
            revision = row["revision"]
            member = data["file"]
            filename = member.rsplit("/", 1)[-1]
            directory_name = member.rpartition("/")[0]
            package = component + ("/" + directory_name if directory_name else "")
            require(package in confirmed_imports, "Build constraint must belong to an affected Go import path")
            publications = {s["id"] for s in sources if s["kind"] in ("advisory", "database")}
            cited_file = re.compile(r"(?<![\w.-])" + re.escape(filename) + r"(?![\w-]|\.\w)")
            require(any(cited_file.search(f["text"]) for f in fragments if f["source_id"] in publications),
                    "Build constraint file must be named by the advisory")
            primary = _bounded_read(local_path(f".verification/{sid}.zip", directory), 16 * MAX_BYTES)
            require(data == release_build_header(primary, component, revision, member),
                    "Build scope differs from the versioned module archive")
            fetch_url = f"https://proxy.golang.org/{component}/@v/{revision}.zip"
            require(url == fetch_url, "Build constraint source must be the exact Go module release")
            kind = "documentation"
            pointers = ["/module", "/version", "/file", "/build_header"]
        elif context_record:
            identifier = row["record"]
            require(supports_fix_sources and confirmed and sid == "context_" + _source_id(identifier)
                    and url == _record_url(identifier), "Invalid contextual GoDB source")
            data = strict_json(raw)
            pointers, linked = _related_go_record(data, identifier, cve, component)
            related_issues.update(linked)
            fetch_url, kind, revision = url, "advisory", None
        elif context_issue:
            require(supports_fix_sources and url in related_issues and sid == "context_issue_" + url.rsplit("/",1)[1],
                    "Contextual issue must be vouched for by the related official GoDB record")
            permitted = _developer(url, repos, component)
            require(permitted is not None, "Unexpected contextual developer endpoint")
            fetch_url, kind, revision = permitted
            data = _document(raw, fetch_url)
            available = _developer_fields(fetch_url, data, revision, cve, component)
            pointers = [k for k in available if k in {"/number", "/title"}]
        elif publication:
            require(supports_fix_sources and confirmed, "Go publication needs a confirmed component")
            data = strict_json(raw)
            revision, pointers = _published_revision(data, component, url, commits, fragments)
            fetch_url, kind = url, "documentation"
        elif sid == "go_release":
            data = strict_json(raw)
            require(isinstance(data, dict) and isinstance(data.get("families"), list),
                    "Go release declaration excerpt needs a families array")
            revision = row["revision"]
            fetch_url = f"https://proxy.golang.org/{component}/@v/{revision}.zip"
            # A first-party GoDB import or a module whose path names its GitHub
            # repository can use the checksum-pinned archive for source evidence.
            package_path = data.get("package_path")
            proxy_release = (supports_fix_sources and url == fetch_url
                             and isinstance(package_path, str)
                             and (package_path == component or package_path.startswith(component + "/"))
                             and (package_path in confirmed_imports or component.startswith("github.com/")))
            require(format_version != LEGACY_FORMAT and confirmed and
                    (proxy_release or _repo(component) in declared_repos),
                    "Go release needs a registry-confirmed component and official source repository or Go archive")
            identifier_index = data.get("identifier_index")
            return_index = data.get("direct_return_index")
            if "direct_return_index" in data:
                require(isinstance(return_index, dict) and isinstance(return_index.get("targets"), list),
                        "Go direct return index needs a targets array")
            if "identifier_index" in data:
                require(isinstance(identifier_index, dict) and isinstance(identifier_index.get("identifiers"), list),
                        "Go release identifier index needs an identifiers array")
            require(data == release_declarations(component, revision, data["families"],
                                                 include_calls="same_receiver_calls" in data,
                                                 identifiers=identifier_index["identifiers"] if identifier_index else None,
                                                 compact_identifiers=bool(identifier_index and "locations" in identifier_index),
                                                 include_packages="package_inventory" in data,
                                                 package_path=data.get("package_path"),
                                                 direct_return_targets=return_index["targets"] if return_index else None),
                    "Go declaration excerpts differ from the pinned developer release")
            tag = revision
            if "package_path" in data and (pseudo := re.search(r"-\d{14}-([0-9a-f]{12})$", revision)):
                tag = pseudo[1]
            require(proxy_release or url == f"https://{_repo(component)}/tree/{tag}", "Invalid Go release repository URL")
            kind = "documentation"
            pointers = [f"/declarations/{i}" for i in range(len(data["declarations"]))]
            pointers += [f"/same_receiver_calls/{i}" for i in range(len(data.get("same_receiver_calls", [])))]
            if identifier_index:
                pointers.extend(["/version", "/go_sum", "/archive_sha256", "/identifier_index"])
            if "package_path" in data:
                pointers.append("/package_path")
                if not identifier_index:
                    pointers.extend(["/version", "/go_sum", "/archive_sha256"])
            if return_index:
                pointers.extend(f"/direct_return_index/calls/{i}" for i in range(len(return_index["calls"])))
            if "package_inventory" in data:
                pointers.append("/package_inventory")
        elif fix:
            require(supports_fix_sources and sid[4:] in commits and confirmed,
                    "Fix excerpt is not tied to a verified upstream commit")
            repo, revision = commits[sid[4:]]
            public, fetch_url = _fix_urls(repo, revision)
            require(url == public, "Fix excerpt repository or revision mismatch")
            data = strict_json(raw)
            primary_path = local_path(f".verification/{sid}.json", directory)
            require(primary_path.is_file(), "Primary response for fix excerpt is missing")
            primary = _bounded_read(primary_path, MAX_BYTES)
            supported = {f"postsca-go-fix-excerpts/{n}": n for n in range(1, 10)}
            fix_version = supported.get(data.get("format"))
            require(fix_version is not None, "Unsupported fix excerpt format")
            sentence = None
            if fix_version == 8:
                excerpt = data.get("commit_excerpt")
                require(isinstance(excerpt, dict) and isinstance(excerpt.get("location"), dict),
                        "Commit excerpt requires a location")
                sentence = excerpt["location"]
            extracted = commit_projection(strict_json(primary), primary, repo, revision,
                                          include_header_context=fix_version >= 2, include_result_context=fix_version >= 3,
                                          include_fix_references=fix_version >= 4, include_contract=fix_version >= 5,
                                          include_field_guards=fix_version >= 6,
                                          include_output_assertions=fix_version >= 7,
                                          message_sentence=sentence, include_test_configuration=fix_version == 9)
            require(json.dumps(data, sort_keys=True) == json.dumps(extracted, sort_keys=True),
                    "Fix or regression observation differs from the verified upstream response")
            data = extracted
            pointers = projection_pointers(extracted)
            kind = "fix"
        elif upstream:
            permitted = _developer(url, repos, component) or linked_advisories.get(url)
            require(url in references and permitted is not None, "Developer link is not vouched for by a registry record")
            fetch_url, kind, revision = permitted
            if (supports_fix_sources and url.startswith("https://go.dev/cl/")
                    and row["fetch_url"] == fetch_url + "?o=CURRENT_REVISION"):
                fetch_url = row["fetch_url"]
            data = _document(raw, fetch_url)
            pointers = _developer_fields(fetch_url, data, revision, cve, component)
            if format_version in REPOSITORY_FORMATS and "/security-advisories/" in fetch_url:
                if isinstance(data.get("publisher"), dict) and data["publisher"].get("login"):
                    pointers.append("/publisher/login")
                for i, item in enumerate(data.get("vulnerabilities") or []):
                    if isinstance(item, dict):
                        pointers.extend(f"/vulnerabilities/{i}/{k}" for k in
                                        ("package", "vulnerable_version_range", "patched_versions") if item.get(k))
            if commit := _commit_source(row, data, component):
                commits[sid] = commit
        else:
            data = strict_json(raw)
            identifier = row["record"]
            require(sid == _source_id(identifier) and url == _record_url(identifier), "Unexpected registry source")
            pointers, match, ids, links, origin = _registry_fields(identifier, data, cve, component,
                                                                   confirmed_ghsas=confirmed_ghsas)
            if format_version in REPOSITORY_FORMATS and match and re.fullmatch(GHSA, identifier):
                if advisory := _linked_repository_advisory(data, identifier, links):
                    linked_advisories[advisory[0]] = advisory[1]
            if format_version in REPOSITORY_FORMATS and match and re.fullmatch(GHSA, identifier) and ids == {identifier}:
                confirmed_ghsas.add(identifier)
            if re.fullmatch(CVE, identifier):
                rejected = data["cveMetadata"]["state"] == "REJECTED"
                if not rejected and cna_packages:
                    for i, affected in enumerate(data["containers"]["cna"].get("affected", [])):
                        if (affected.get("packageName") in cna_packages and
                            affected.get("collectionURL","").rstrip("/") in {"https://pkg.go.dev","https://proxy.golang.org"}):
                            base = f"/containers/cna/affected/{i}/"
                            for field in ("packageName", "collectionURL", "versions", "programRoutines", "defaultStatus"):
                                if field in affected and base + field not in pointers:
                                    pointers.append(base + field)
            confirmed |= match
            if match and re.fullmatch(GO, identifier):
                for pointer in pointers:
                    if pointer.endswith("/ecosystem_specific/imports"):
                        imports = {entry["path"] for entry in _objects(pointer_value(data, pointer))
                                   if isinstance(entry.get("path"), str)}
                        confirmed_imports.update(imports)
                        if supports_cna_packages and _cves(data, identifier) == {cve}:
                            # These pointers were emitted only for the exact Go module.
                            cna_packages.update(imports)
            aliases.update(ids)
            references.update(links)
            if match and _repo_url(origin):
                declared_repos.add(_repo_url(origin))
            if match and (go_repo := _go_repository(component)) and origin == f"https://cs.opensource.google/go/x/{go_repo}":
                declared_repos.add(_repo(component))
            if not direct and _repo_url(origin):
                repos.add(_repo_url(origin).lower())
            fetch_url, kind, revision = url, "database", None
        require(row["fetch_url"] == fetch_url and row["kind"] == kind and row["revision"] == revision and
                row["retrieved_on"] == row["retrieved_at"][:10], "Source metadata mismatch")
        published = _fragments(sid, data, pointers)
        fragments.extend(published)
        if (format_version in (FORMAT, EXCERPT_FORMAT) and upstream and "/security-advisories/" in fetch_url
                and not any(f["locator"] == "/description" for f in published)):
            fragments.extend(_advisory_exclusion_fragments(sid, data.get("description")))
        if format_version != LEGACY_FORMAT and upstream and revision and "/message" in pointers:
            fragments.extend(_commit_call_mentions(sid, data["message"]))
        sources.append(row)
    if not re.fullmatch(CVE, cve) and _source_id(cve) not in seen:
        # An alias alone cannot establish that the named Go/GHSA record is current and covers this module.
        confirmed = False
        aliases.clear()
    return {"target": source_target(cve, component), "component_confirmed": confirmed,
            "cve_rejected": rejected, "aliases": sorted(aliases), "sources": sources, "fragments": fragments, "gaps": gaps}


def load_sources(directory, cve, component):
    directory = Path(directory).resolve()
    target = source_target(cve, component)
    cve = _key(cve)
    try:
        doc = strict_json(_bounded_read(local_path(MANIFEST, directory), 16 * MAX_BYTES))
        version = doc["format"]
        require(version in (LEGACY_FORMAT, RELEASE_FORMAT, FIX_FORMAT, CNA_FORMAT, *REPOSITORY_FORMATS)
                and doc["target"] == target, "Source package target mismatch")
        rows, gaps = doc["sources"], doc["gaps"]
        max_sources = 120 + 2 * MAX_UPSTREAM + 1 if version in (FIX_FORMAT, CNA_FORMAT, *REPOSITORY_FORMATS) else 128
        require(isinstance(rows, list) and len(rows) <= max_sources and isinstance(gaps, list) and
                all(isinstance(v, str) for v in gaps), "Malformed source manifest")
        verified = _assemble(directory, cve, component, rows, gaps, format_version=version)
        require(doc == {"format": version, **verified}, "Source manifest no longer matches the cited originals")
    except (KeyError, TypeError, IndexError, AttributeError) as exc:
        raise ValueError(f"Malformed source package: {exc}") from exc
    return verified


def _add_build_scope(package, component, bundle, rows, gaps):
    """Collect named build headers at explicit inclusive maintainer release bounds."""
    if not re.fullmatch(r"[a-z0-9.-]+(?:/[a-z0-9._-]+)*", component) or {".", ".."}.intersection(component.split("/")):
        return
    fragments = bundle["fragments"]
    upstream = {s["id"] for s in rows if "/security-advisories/" in s["fetch_url"]}
    files = set()
    for field in fragments:
        if field["source_id"] in upstream and field["locator"] == "/description":
            for line in field["text"].splitlines():
                if re.search(r"\bbuild (?:tag|constraint)s?\b", line, re.I):
                    files.update(re.findall(r"\b([A-Za-z0-9_]+\.go)\b", line))
    if len(files) != 1:
        return
    filename, = files
    packages, versions = set(), set()
    for field in fragments:
        if field["locator"].endswith("/ecosystem_specific/imports"):
            packages.update(p["path"] for p in _objects(strict_json(field["text"].encode()))
                            if isinstance(p.get("path"), str) and (p["path"] == component or
                                                                    p["path"].startswith(component + "/")))
        if field["source_id"] in upstream and field["locator"].endswith("/vulnerable_version_range"):
            prefix = field["locator"].rsplit("/", 1)[0]
            if any(other["source_id"] == field["source_id"] and other["locator"] == prefix + "/package"
                   and isinstance(pkg := strict_json(other["text"].encode()), dict)
                   and pkg.get("name") == component and str(pkg.get("ecosystem", "")).lower() == "go"
                   for other in fragments):
                versions.update(re.findall(r"(?:^|,)\s*(?:>=|<=|=)\s*v?(\d+\.\d+\.\d+)\s*(?=,|$)", field["text"]))
    if len(packages) != 1 or not 1 <= len(versions) <= 2:
        return
    member = "/".join(filter(None, [packages.pop()[len(component):].strip("/"), filename]))
    for number, version in enumerate(sorted(versions), 1):
        tag = "v" + version
        url = f"https://proxy.golang.org/{component}/@v/{tag}.zip"
        try:
            raw = _fetch(url)
            header = release_build_header(raw, component, tag, member)
            key = f"build_scope_{number}"
            path = "originals/" + key + ".json"
            write_json(package / path, header)
            (package / ".verification").mkdir(exist_ok=True)
            (package / ".verification" / (key + ".zip")).write_bytes(raw)
            stamp = datetime.now(timezone.utc).isoformat()
            rows.append({"id":key, "url":url, "fetch_url":url, "kind":"documentation", "revision":tag,
                         "path":path, "sha256":sha((package / path).read_bytes()), "retrieved_at":stamp,
                         "retrieved_on":stamp[:10]})
        except (ValueError, OSError) as exc:
            gaps.append(f"Build scope for {member} in {tag}: {exc}")


def collect_sources(cve, component, aliases, directory):
    """Build a new atomic package from public GET endpoints, keeping retrieval gaps."""
    source_target(cve, component)
    cve = _key(cve)
    dest = Path(directory).absolute()
    require(not dest.exists(), "Source package directory already exists")
    dest.parent.mkdir(parents=True, exist_ok=True)
    gaps = []
    explicit = {_key(x) for x in aliases if isinstance(x, str)}
    go_ids, ghsa_ids = set(), set()
    go_index = {}
    if not re.fullmatch(GO, cve):
        go_ids.update(_ids(explicit, GO))
        try:
            go_index = _go_index()
            go_ids.update(go_index.get(cve, []))
        except (OSError, ValueError) as exc:
            gaps.append(f"Go vulnerability index: {exc}")
    if re.fullmatch(CVE, cve):
        ghsa_ids.update(_ids(explicit, GHSA))
        try:
            listing = strict_json(_fetch(GHSA_API.rstrip("/") + "?cve_id=" + cve + "&ecosystem=go&per_page=100"))
            require(isinstance(listing, list), "Invalid GHSA index")
            ghsa_ids.update(_ids((row.get("ghsa_id") for row in _objects(listing)), GHSA))
        except (OSError, ValueError) as exc:
            gaps.append(f"GHSA lookup: {exc}")
        for ghsa in ghsa_ids:
            go_ids.update(go_index.get(ghsa, []))
    records = [cve, *sorted(ghsa_ids), *sorted(go_ids)]
    require(len(records) <= 120, "Too many alias records for one advisory")
    with tempfile.TemporaryDirectory(dir=dest.parent, prefix=".sources-") as tmp:
        package = Path(tmp) / "package"
        (package / "originals").mkdir(parents=True)
        rows, links, repos = [], set(), set()
        linked_advisories = {}
        confirmed = False
        direct = _repo(component)
        if direct:
            repos.add(direct.lower())

        def save(sid, url, actual, kind, revision, raw, identifier=None):
            now = datetime.now(timezone.utc).isoformat()
            path = f"originals/{sid}.json"
            (package / path).write_bytes(raw)
            row = {"id": sid, "url": url, "fetch_url": actual, "path": path, "sha256": sha(raw),
                   "kind": kind, "retrieved_at": now, "retrieved_on": now[:10], "revision": revision}
            if identifier:
                row["record"] = identifier
            rows.append(row)

        confirmed_ghsas = set()
        for identifier in records:
            url = _record_url(identifier)
            try:
                raw = _fetch(url)
                record = strict_json(raw)
                _, match, ids, refs, origin = _registry_fields(identifier, record, cve, component,
                                                              confirmed_ghsas=confirmed_ghsas)
                if match and re.fullmatch(GHSA, identifier):
                    if advisory := _linked_repository_advisory(record, identifier, refs):
                        linked_advisories[advisory[0]] = advisory[1]
                if match and re.fullmatch(GHSA, identifier) and ids == {identifier}:
                    confirmed_ghsas.add(identifier)
                confirmed |= match
                links.update(refs)
                if not direct and _repo_url(origin):
                    repos.add(_repo_url(origin).lower())
                save(_source_id(identifier), url, url, "database", None, raw, identifier)
            except (ValueError, OSError, KeyError, TypeError, AttributeError) as exc:
                gaps.append(f"{identifier}: {exc}")
        upstream = [(url, spec) for url in sorted(links)
                    if (spec := _developer(url, repos, component) or linked_advisories.get(url))]
        unverified = len(links) - len(upstream)
        if unverified:
            gaps.append(f"{unverified} reference(s) outside supported, verified upstream metadata endpoints")
        if len(upstream) > MAX_UPSTREAM:
            gaps.append("Additional developer references exceeded the package limit")
        for i, (url, (actual, kind, revision)) in enumerate(upstream[:MAX_UPSTREAM], 1):
            try:
                raw = _fetch(actual)
                _developer_fields(actual, _document(raw, actual), revision, cve, component)
                save(f"upstream_{i}", url, actual, kind, revision, raw)
            except (ValueError, OSError, KeyError, TypeError, AttributeError) as exc:
                gaps.append(f"Developer reference {url}: {exc}")
        if confirmed:
            add_fix_excerpts(package, rows, gaps, component)
        result = _assemble(package, cve, component, rows, gaps)
        if confirmed:
            count = len(rows)
            _add_build_scope(package, component, result, rows, gaps)
            if len(rows) != count:
                result = _assemble(package, cve, component, rows, gaps)
        if not result["component_confirmed"]:
            gaps.append("No registry record identifies this exact Go module")
        if result["cve_rejected"]:
            gaps.append("The official CVE record is REJECTED")
        write_json(package / MANIFEST, {"format": FORMAT, **result})
        verified = load_sources(package, cve, component)
        package.rename(dest)
    return verified

