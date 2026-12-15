"""Check generation-output mechanics; never review CVE content or admit a profile.

Run from any CWD; paths are relative to this evidence package. No network access.
Exit 0: mechanical checks passed; 1: failed; 2: checks unavailable.
The date-time checker intentionally supports timestamps emitted by this run:
four-digit calendar date, uppercase T, seconds 00..59, optional 1..6 fractional
digits, and uppercase Z or a numeric timezone offset. Leap seconds and the
RFC3339 unknown-offset spelling -00:00 are outside this explicitly stated subset.
"""
from __future__ import annotations

from datetime import datetime, timezone
import hashlib
import importlib.util
import json
import os
from pathlib import Path, PurePosixPath
import re
import sys
import tempfile

sys.dont_write_bytecode = True
ROOT = Path(__file__).resolve().parents[2]
DATE_TIME_PATTERN = re.compile(
    r"[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}"
    r"(?:\.[0-9]{1,6})?(?:Z|[+-][0-9]{2}:[0-9]{2})"
)


class Invalid(ValueError):
    pass


class Unavailable(RuntimeError):
    pass


def require(condition, message):
    if not condition:
        raise Invalid(message)


def sha(data):
    return hashlib.sha256(data).hexdigest()


def json_pointer(parts):
    return "".join("/" + str(part).replace("~", "~0").replace("/", "~1") for part in parts)


def local_path(raw):
    require(isinstance(raw, str) and bool(raw), "Expected a package-relative path")
    posix = PurePosixPath(raw)
    require(not posix.is_absolute() and not any(char in raw for char in ("\\", ":", "\x00"))
            and ".." not in posix.parts and raw != "." and str(posix) == raw,
            f"Noncanonical package path: {raw!r}")
    path = ROOT.joinpath(*posix.parts)
    require(path.resolve().is_relative_to(ROOT), f"Path escapes package: {raw}")
    return path


def load_module(name, relative):
    spec = importlib.util.spec_from_file_location(name, local_path(relative))
    if spec is None or spec.loader is None:
        raise Unavailable(f"Cannot load {relative}")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def run_datetime(value):
    if not isinstance(value, str) or DATE_TIME_PATTERN.fullmatch(value) is None:
        return False
    if value.endswith("-00:00"):
        return False
    # fromisoformat checks the calendar and clock. Check offset minutes ourselves:
    # Python normalizes some overflowing minute spellings, which this subset forbids.
    if value[-1] != "Z" and (int(value[-5:-3]) > 23 or int(value[-2:]) > 59):
        return False
    try:
        parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
        return parsed.tzinfo is not None and parsed.utcoffset() is not None
    except ValueError:
        return False


class Checker:
    def __init__(self):
        self.checks = []
        self.observed_artifacts = {}
        self.integrity = None
        self.report = None
        self.profile = None
        self.profile_path = None
        self.sources = {}
        self.fragments = {}
        self.profile_sources = {}
        self.inputs = {}
        self.referenced_originals = set()

    def run(self, code, path, pointer, action):
        check = {"code": code, "path": path, "pointer": pointer}
        try:
            result = action()
            check.update(status="passed", message="Mechanical check passed")
        except Unavailable as exc:
            check.update(status="unverified", message=str(exc))
            result = None
        except Exception as exc:
            check.update(status="failed", message=f"{type(exc).__name__}: {exc}")
            result = None
        self.checks.append(check)
        return result

    def read(self, relative):
        data = local_path(relative).read_bytes()
        self.observed_artifacts[relative] = sha(data)
        return data

    def document(self, relative):
        require(self.integrity is not None, "Package JSON reader unavailable")
        return self.integrity.strict_json(self.read(relative))

    def index(self, items, key="id"):
        require(isinstance(items, list), "Expected an array")
        result = {}
        for item in items:
            require(isinstance(item, dict), "Expected an object entry")
            value = item[key]
            require(isinstance(value, str) and value and value not in result,
                    f"Missing or duplicate {key}: {value!r}")
            result[value] = item
        return result

    def schema_check(self):
        try:
            from jsonschema import Draft202012Validator, FormatChecker
        except ImportError as exc:
            raise Unavailable(f"JSON Schema dependency unavailable: {exc}") from exc
        checker = FormatChecker()
        checker.checks("date-time")(run_datetime)
        require("date-time" in checker.checkers, "Local date-time checker is not registered")
        schema = self.document("context/generation-report.schema.json")
        Draft202012Validator.check_schema(schema)
        validator = Draft202012Validator(schema, format_checker=checker)
        errors = sorted(validator.iter_errors(self.report), key=lambda error: str(list(error.absolute_path)))
        require(not errors, "; ".join(
            json_pointer(e.absolute_path) + ": " + e.message
            for e in errors[:20]))

    def verify_times(self):
        run = self.report["run"]
        require(run_datetime(run["started_at"]) and run_datetime(run["finished_at"]),
                "Run timestamps fall outside the declared date-time subset")
        start = datetime.fromisoformat(run["started_at"].replace("Z", "+00:00"))
        finish = datetime.fromisoformat(run["finished_at"].replace("Z", "+00:00"))
        require(start <= finish, "finished_at precedes started_at")

    def artifact(self, artifact):
        data = self.read(artifact["path"])
        require(sha(data) == artifact["sha256"], f"SHA-256 mismatch: {artifact['path']}")
        return data

    def verify_inputs(self):
        self.inputs = self.index(self.report["inputs"], "path")
        for index, artifact in enumerate(self.report["inputs"]):
            self.run("input_sha256", "drafts/generation-report.json", f"/inputs/{index}",
                     lambda artifact=artifact: self.artifact(artifact))
        core = {
            "sources.json", "fragments.json", "facts.json", "module-attribution.json",
            "context/section-2.4.txt", "context/section-2.4.json",
            "context/profile.schema.json", "context/catalog.json",
            "context/generation-report.schema.json", "context/supported-go-checks.json",
            "context/supported-go-checks.md", "tasks/generate.md", "tasks/verify.md",
        }
        require(core.issubset(self.inputs), f"Required task inputs are not recorded: {sorted(core - self.inputs.keys())}")

    def verify_draft(self):
        artifact = self.report["draft"]
        if artifact is None:
            require(self.report["status"] == "blocked", "A ready draft requires its artifact")
            return
        require(artifact["path"] == "drafts/profile.json", "This assignment writes drafts/profile.json")
        raw = self.artifact(artifact)
        self.profile_path = artifact["path"]
        self.profile = self.integrity.strict_json(raw)
        require(isinstance(self.profile, dict), "Draft profile must be an object")
        self.profile_sources = self.index(self.profile["sources"])

    def evidence(self, item, *, in_profile, allow_unusable):
        identifier = item["source"] if in_profile else item["source_id"]
        require(identifier in self.sources, f"Unknown source ID: {identifier!r}")
        if in_profile:
            require(identifier in self.profile_sources, f"Source is absent from profile.sources: {identifier}")
        locator = item["locator"]
        require(isinstance(locator, str) and locator.startswith("fragment:") and len(locator) > 9,
                "Evidence requires fragment:<id>")
        fragment_id = locator[len("fragment:"):]
        require(fragment_id in self.fragments, f"Unknown fragment ID: {fragment_id}")
        fragment = self.fragments[fragment_id]
        require(fragment["source_id"] == identifier, "Fragment/source pairing differs")
        source = self.sources[identifier]
        if not allow_unusable:
            require(source.get("usable_for_cve_claims") is not False,
                    "Availability-only source cannot support a profile or extracted CVE claim")
        raw = self.read(source["local_path"])
        require(sha(raw) == source["sha256"] == fragment["source_sha256"],
                "Referenced original/fragment SHA-256 differs")
        self.referenced_originals.add(source["local_path"])

    def verify_profile_sources(self):
        for index, source in enumerate(self.profile["sources"]):
            def check(source=source):
                identifier = source["id"]
                require(identifier in self.sources, f"Unknown profile source: {identifier}")
                original = self.sources[identifier]
                allowed_urls = {original.get(key) for key in ("url", "canonical_url", "resolved_url")}
                require(source["url"] in allowed_urls, "Profile URL differs from all saved source URLs")
                require(source["retrieved_on"] == original["retrieved_on"], "Profile retrieval date differs")
                if "revision" in source:
                    require(source["revision"] == original.get("revision"), "Profile source revision differs")
            self.run("profile_source_metadata", self.profile_path, f"/sources/{index}", check)

    def verify_profile_evidence(self):
        def walk(value, pointer=""):
            if isinstance(value, dict):
                if "support" in value:
                    for index, item in enumerate(value["support"]["evidence"]):
                        self.run("profile_evidence", self.profile_path, f"{pointer}/support/evidence/{index}",
                                 lambda item=item: self.evidence(item, in_profile=True, allow_unusable=False))
                for key, child in value.items():
                    walk(child, pointer + "/" + key.replace("~", "~0").replace("/", "~1"))
            elif isinstance(value, list):
                for index, child in enumerate(value):
                    walk(child, pointer + f"/{index}")
        walk(self.profile)

    def report_pointer(self, value):
        if value is None:
            return
        require(self.profile is not None, "Non-null profile pointer without a draft")
        self.integrity.pointer_value(self.profile, value)

    def verify_report_entries(self):
        for collection in ("claims", "unresolved"):
            entries = self.report[collection]
            self.run("unique_ids", "drafts/generation-report.json", "/" + collection,
                     lambda entries=entries: self.index(entries))
            for index, entry in enumerate(entries):
                prefix = f"/{collection}/{index}"
                self.run("profile_pointer", "drafts/generation-report.json", prefix + "/profile_pointer",
                         lambda entry=entry: self.report_pointer(entry["profile_pointer"]))
                for number, item in enumerate(entry["evidence"]):
                    self.run("report_evidence", "drafts/generation-report.json", f"{prefix}/evidence/{number}",
                             lambda item=item, collection=collection: self.evidence(
                                 item, in_profile=False, allow_unusable=collection == "unresolved"))

    def verify_hints(self):
        expected = set()
        if self.profile is not None:
            expected = {f"/scenarios/{i}/conditions/{j}"
                        for i, scenario in enumerate(self.profile["scenarios"])
                        for j, _ in enumerate(scenario["conditions"])}
        seen = set()
        for hint in self.report["support_hints"]:
            pointer = hint["condition_pointer"]
            if pointer is None:
                continue  # Schema allows an unrepresented provisional condition.
            require(pointer not in seen, f"Repeated support hint: {pointer}")
            require(pointer in expected, f"Hint does not refer to a draft condition: {pointer}")
            self.report_pointer(pointer)
            seen.add(pointer)
        require(seen == expected, f"Missing condition hints: {sorted(expected - seen)}")

    def verify_original_inventory(self):
        missing = self.referenced_originals - self.inputs.keys()
        require(not missing, f"Referenced originals missing from report inputs: {sorted(missing)}")

    def verify_tool_reports(self):
        saved = self.document("reports/package-check.json")
        fresh = self.integrity.Verifier().verify(None)
        require(saved.get("integrity_status") == fresh["integrity_status"] == "passed",
                "Saved or freshly repeated package integrity check did not pass")
        require(saved.get("activation_allowed") is False and saved.get("content_verification") == "not_performed",
                "Package report must not certify content or activation")
        require(saved.get("summary") == fresh["summary"], "Saved package-check summary differs from fresh checks")
        fields = ("code", "path", "pointer", "status")
        signatures = lambda report: [tuple(check.get(field) for field in fields) for check in report["checks"]]
        require(signatures(saved) == signatures(fresh), "Saved package checks differ from the current frozen inputs")
        if self.profile is None:
            return
        saved = self.document("reports/structural-check.json")
        module = load_module("generation_mechanical_profile_checker", "tools/check_profile.py")
        fresh, exit_code = module.check(local_path(self.profile_path))
        if fresh.get("representation_status") == "unverified":
            raise Unavailable("Fresh profile representation check unavailable: " + json.dumps(fresh["stages"], ensure_ascii=False))
        require(exit_code == 0 and saved.get("representation_status") == fresh["representation_status"] == "passed",
                "Saved or fresh profile representation check did not pass")
        require(saved.get("profile") == fresh["profile"], "Structural report checks a different profile path/hash")
        require(saved.get("resources") == fresh["resources"], "Structural validator resources differ")
        require(saved.get("schema_version") == fresh["schema_version"] and saved.get("catalog_version") == fresh["catalog_version"],
                "Structural report schema/catalog versions differ")
        require(saved.get("stages") == fresh["stages"], "Saved structural/semantic/content stages differ from fresh execution")
        require(saved.get("activation_allowed") is False, "Structural report must not permit activation")

    def verify(self):
        self.integrity = self.run("load_integrity_tool", "tools/verify_package.py", "",
                                  lambda: load_module("generation_mechanical_integrity", "tools/verify_package.py"))
        if self.integrity is None:
            return self.result()
        self.report = self.run("generation_report_json", "drafts/generation-report.json", "",
                               lambda: self.document("drafts/generation-report.json"))
        sources = self.run("sources_json", "sources.json", "", lambda: self.document("sources.json"))
        fragments = self.run("fragments_json", "fragments.json", "", lambda: self.document("fragments.json"))
        for path, document in (("drafts/generation-report.json", self.report),
                               ("sources.json", sources), ("fragments.json", fragments)):
            self.run("object_document", path, "", lambda document=document: require(
                isinstance(document, dict), "The document root must be an object"))
        if not isinstance(self.report, dict) or not isinstance(sources, dict) or not isinstance(fragments, dict):
            return self.result()
        self.run("source_ids", "sources.json", "/sources", lambda: setattr(self, "sources", self.index(sources["sources"])))
        self.run("fragment_ids", "fragments.json", "/fragments", lambda: setattr(self, "fragments", self.index(fragments["fragments"])))
        self.run("report_schema", "drafts/generation-report.json", "", self.schema_check)
        self.run("run_timestamps", "drafts/generation-report.json", "/run", self.verify_times)
        self.run("report_inputs", "drafts/generation-report.json", "/inputs", self.verify_inputs)
        self.run("draft_artifact", "drafts/generation-report.json", "/draft", self.verify_draft)
        if self.profile is not None:
            self.run("profile_sources", self.profile_path, "/sources", self.verify_profile_sources)
            self.run("all_profile_evidence", self.profile_path, "", self.verify_profile_evidence)
        self.run("report_claims_and_gaps", "drafts/generation-report.json", "", self.verify_report_entries)
        self.run("exact_condition_hints", "drafts/generation-report.json", "/support_hints", self.verify_hints)
        self.run("referenced_original_inventory", "drafts/generation-report.json", "/inputs", self.verify_original_inventory)
        self.run("actual_tool_results", "reports/package-check.json", "", self.verify_tool_reports)
        return self.result()

    def result(self):
        failed = sum(check["status"] == "failed" for check in self.checks)
        unverified = sum(check["status"] == "unverified" for check in self.checks)
        return {
            "format_version": "1.0.0", "purpose": "generation_output_mechanics_only",
            "checked_at_utc": datetime.now(timezone.utc).isoformat(),
            "status": "failed" if failed else "unverified" if unverified else "passed",
            "content_verification": "not_performed", "activation_allowed": False,
            "date_time_scope": "ISO/RFC3339 subset: valid YYYY-MM-DDTHH:MM:SS[.1..6 digits], Z or numeric offset; no leap seconds or -00:00",
            "limitations": [
                "Source truth, necessity/sufficiency of conditions, mechanism, scope and completeness are not reviewed.",
                "Evidence checks validate identifiers, locations and bytes, not whether the fragment entails the claim.",
                "Availability-only evidence is permitted in unresolved notes; its interpretation is not independently reviewed.",
                "Successful mechanics never admit or activate a profile; an independent substantive invocation is still required.",
            ],
            "summary": {"passed": len(self.checks) - failed - unverified, "failed": failed, "unverified": unverified},
            "artifacts": [{"path": path, "sha256": value} for path, value in sorted(self.observed_artifacts.items())],
            "checks": self.checks,
        }


def main():
    for stream in (sys.stdout, sys.stderr):
        if hasattr(stream, "reconfigure"):
            stream.reconfigure(encoding="utf-8")
    result = Checker().verify()
    destination = local_path("reports/generation-output-check.json")
    require(destination.resolve().is_relative_to(ROOT / "reports"), "Output must remain under reports/")
    temporary = None
    try:
        destination.parent.mkdir(parents=True, exist_ok=True)
        with tempfile.NamedTemporaryFile(mode="w", encoding="utf-8", newline="\n",
                                         dir=destination.parent, prefix=".generation-output-", suffix=".tmp",
                                         delete=False) as stream:
            temporary = Path(stream.name)
            json.dump(result, stream, ensure_ascii=False, indent=2, allow_nan=False)
            stream.write("\n")
        os.replace(temporary, destination)
    finally:
        if temporary is not None and temporary.exists():
            temporary.unlink()
    print(json.dumps({"status": result["status"], "summary": result["summary"],
                      "report": destination.relative_to(ROOT).as_posix(),
                      "content_verification": "not_performed", "activation_allowed": False}, ensure_ascii=False))
    return 1 if result["status"] == "failed" else 2 if result["status"] == "unverified" else 0


if __name__ == "__main__":
    raise SystemExit(main())
