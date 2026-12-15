"""Admission against the reviewed artifact and independent real Go analyses."""
import hashlib
import json
import os
from pathlib import Path, PurePosixPath
import shutil
import subprocess
import sys
import tempfile
import unittest
import zipfile

from tests.test_analyze import assert_repeated_analysis
from tests.test_prepare import resolve_pointer


ROOT = Path(__file__).resolve().parents[1]
ARCHIVE = ROOT / "tests/fixtures/admission/cve-2019-11254-verification-review.zip"
PREFIX = "evidence/CVE-2019-11254/"
EXPECTED_ID = "cve-2019-11254:evidence-draft"
EXPECTED_SHA = "904c8243b34af9d3996a0d4890120fbd7db4e404c0114c1abf158a0f9f0f38d0"
GO = os.environ.get("POSTSCA_GO") or shutil.which("go")
if not GO and (ROOT / ".tools/go/bin/go.exe").is_file():
    GO = str(ROOT / ".tools/go/bin/go.exe")


def extract_package(directory):
    """Extract only this package, after validating every selected archive path."""
    package = directory / "package"
    package.mkdir()
    with zipfile.ZipFile(ARCHIVE) as archive:
        for entry in archive.infolist():
            if not entry.filename.startswith(PREFIX) or entry.is_dir():
                continue
            relative = PurePosixPath(entry.filename[len(PREFIX):])
            if relative.is_absolute() or ".." in relative.parts or "\\" in str(relative):
                raise ValueError("Unsafe evidence archive path")
            destination = package.joinpath(*relative.parts)
            if not destination.resolve().is_relative_to(package.resolve()):
                raise ValueError("Evidence archive path escapes package")
            destination.parent.mkdir(parents=True, exist_ok=True)
            destination.write_bytes(archive.read(entry))
    return package


def read_json(path):
    return json.loads(path.read_bytes())


def write_json(path, value):
    path.write_text(json.dumps(value, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")


def aggregate(statuses):
    return "failed" if "failed" in statuses else "unverified" if "unverified" in statuses else "passed"


def recompute_groups(report):
    checks = {check["id"]: check for check in report["checks"]}
    for family in ("stages", "requested_groups"):
        for group in report[family].values():
            group["status"] = aggregate([checks[cid]["status"] for cid in group["check_ids"]])


def mandatory_uncertainty(report):
    """A self-consistent report that fraudulently assigns a condition to completeness."""
    check = next(row for row in report["checks"] if row["id"] == "parameter.shape.expected_literal")
    check.update(status="unverified", reason="The required input class is not substantiated.",
                 required_correction="Establish the required input class from applicable sources.",
                 impact=[{"scope": "completeness"}])
    recompute_groups(report)
    report["gates"]["completeness"]["blocking_check_ids"].append(check["id"])
    # The forged report still claims that its only scenario is admissible.
    assert report["gates"]["recommendation"] == "eligible_partial"
    assert report["gates"]["scenarios"][0]["gate"]["status"] == "passed"


def omit_mandatory_check(report, removed_id="omissions.scanner_cpu", fallback_id=None):
    """Keep groups/pointer inventory populated while removing the scenario omissions review."""
    removed = next(row for row in report["checks"] if row["id"] == removed_id)
    report["checks"] = [row for row in report["checks"] if row["id"] != removed_id]
    if fallback_id is not None:
        fallback = next(row for row in report["checks"] if row["id"] == fallback_id)
    else:
        fallback = next(row for row in report["checks"] if row["category"] == "administrative")
    for at in [removed["profile_pointer"], *removed["related_profile_pointers"]]:
        if at != fallback["profile_pointer"] and at not in fallback["related_profile_pointers"]:
            fallback["related_profile_pointers"].append(at)
    for family in ("stages", "requested_groups"):
        for group in report[family].values():
            group["check_ids"] = [cid for cid in group["check_ids"] if cid != removed_id]
    for entry in report["pointer_coverage"]["inventory"]:
        if removed_id in entry["check_ids"]:
            entry["check_ids"] = [cid for cid in entry["check_ids"] if cid != removed_id]
            if not entry["check_ids"]:
                entry["check_ids"] = [fallback["id"]]
    recompute_groups(report)


class AdmissionValidationTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.directory = tempfile.TemporaryDirectory(prefix=".admission-validation-", dir=ROOT)
        cls.addClassCleanup(cls.directory.cleanup)
        cls.work = Path(cls.directory.name)
        cls.original = extract_package(cls.work)

    def setUp(self):
        self.case = Path(tempfile.mkdtemp(prefix="case-", dir=self.work))
        self.package = self.case / "package"
        shutil.copytree(self.original, self.package)
        self.report_path = self.package / "reports/verification.json"
        self.report = read_json(self.report_path)

    def validate(self):
        from postsca.admission_validation import validate_admission
        return validate_admission(self.package)

    def reject_report(self, mutation, message=None):
        mutation(self.report)
        write_json(self.report_path, self.report)
        with self.assertRaisesRegex(ValueError, message or ".+"):
            self.validate()

    def test_reviewed_artifact_is_registered_by_verifier_decision(self):
        result = self.validate()
        self.assertEqual(result["profile_document"]["profile_id"], EXPECTED_ID)
        self.assertEqual(result["profile_document"]["revision"], 1)
        self.assertEqual(result["recommendation"], "eligible_partial")
        self.assertEqual(result["decision_owner"], "verifier")
        self.assertEqual(result["policy_version"], 2)
        self.assertEqual(result["profile_sha256"], EXPECTED_SHA)
        self.assertEqual(result["profile_bytes"], (self.package / "drafts/profile.json").read_bytes())
        self.assertEqual(result["report_sha256"], hashlib.sha256(self.report_path.read_bytes()).hexdigest())
        self.assertEqual(result["manifest_sha256"], hashlib.sha256((self.package / "package-manifest.json").read_bytes()).hexdigest())

    def test_modified_profile_bytes_are_rejected_even_for_equivalent_json(self):
        path = self.package / "drafts/profile.json"
        path.write_bytes(path.read_bytes() + b"\n")
        with self.assertRaisesRegex(ValueError, "reviewed draft SHA-256 mismatch"):
            self.validate()

    def test_changed_content_with_stale_subject_is_rejected(self):
        path = self.package / "drafts/profile.json"
        raw = path.read_bytes()
        changed = raw.replace(b'"choose"', b'"influence"')
        self.assertNotEqual(changed, raw)
        path.write_bytes(changed)
        with self.assertRaisesRegex(ValueError, "reviewed draft SHA-256 mismatch"):
            self.validate()

    def test_negative_final_decision_is_rejected(self):
        self.reject_report(lambda report: report["gates"].update(recommendation="draft_only"),
                           "second verifier did not approve")

    def test_missing_and_unknown_final_decisions_are_rejected(self):
        for recommendation in (None, "approved", "unverified", "failed"):
            with self.subTest(recommendation=recommendation):
                self.reject_report(lambda report: report["gates"].update(recommendation=recommendation),
                                   "second verifier did not approve")
        self.reject_report(lambda report: report.pop("gates"), "missing second verifier decision")

    def test_subject_identity_fields_must_match(self):
        original = read_json(self.report_path)
        for field, value in (("profile_id", "other"), ("revision", 2),
                             ("schema_version", "unknown"), ("catalog_version", "unknown")):
            with self.subTest(field=field):
                self.report = json.loads(json.dumps(original))
                self.reject_report(lambda report: report["subject"].update({field: value}),
                                   "subject identity/revision mismatch")

    def test_subject_path_must_be_checked_draft(self):
        self.reject_report(lambda report: report["subject"].update(path="drafts/other.json"),
                           "reviewed draft SHA-256 mismatch")

    def test_canonical_numeric_subject_revision_matches(self):
        self.report["subject"]["revision"] = 1.0
        write_json(self.report_path, self.report)
        self.assertEqual(self.validate()["recommendation"], "eligible_partial")

    def test_report_and_profile_are_strict_json(self):
        for path in (self.report_path, self.package / "drafts/profile.json"):
            original = path.read_bytes()
            try:
                for content in (b"plain text", b'{"a": 1, "a": 2}', b'{"value": NaN}'):
                    with self.subTest(path=path, content=content):
                        path.write_bytes(content)
                        with self.assertRaises(ValueError):
                            self.validate()
            finally:
                path.write_bytes(original)

    def test_admission_needs_decision_binding_not_another_full_review(self):
        # A compact decision is enough. Detailed checks remain in the independent
        # reviewer's audit report, not in a second program-owned admission policy.
        write_json(self.report_path, {"subject": self.report["subject"],
                                     "gates": {"recommendation": "eligible_partial"}})
        result = self.validate()
        self.assertEqual(result["recommendation"], "eligible_partial")
        self.assertEqual(result["checks_summary"], {"checks": 0, "groups": 0, "pointers": 0})

    def test_check_inventory_does_not_override_final_decision(self):
        self.report.pop("requested_groups")
        self.report.pop("pointer_coverage")
        self.report.pop("checks")
        write_json(self.report_path, self.report)
        self.assertEqual(self.validate()["recommendation"], "eligible_partial")

    def test_individual_assessments_are_not_reinterpreted_as_admission_policy(self):
        mandatory_uncertainty(self.report)
        # The application follows the final verdict, it does not implement a
        # competing content judge based on check categories or JSON Pointers.
        self.report["gates"]["recommendation"] = "eligible_partial"
        write_json(self.report_path, self.report)
        result = self.validate()
        self.assertEqual(result["recommendation"], "eligible_partial")
        reason = next(row for row in result["reasons"] if row["check_id"] == "parameter.shape.expected_literal")
        self.assertEqual(reason["status"], "unverified")
        self.assertEqual(reason["scope"], "completeness")

    def test_full_profile_and_source_validation_are_not_repeated(self):
        from unittest import mock
        with mock.patch("postsca.profile_validation.validate_profile", side_effect=AssertionError("full validation called")), \
             mock.patch("postsca.admission_validation.validate_profile", create=True,
                        side_effect=AssertionError("admission full validation called")), \
             mock.patch("postsca.evidence_validation.Verifier.verify", side_effect=AssertionError("source validation called")):
            self.assertEqual(self.validate()["recommendation"], "eligible_partial")

    def test_admission_does_not_reread_source_or_technical_check_files(self):
        (self.package / "originals/go-db.json").unlink()
        (self.package / "reports/structural-check.json").unlink()
        self.assertEqual(self.validate()["recommendation"], "eligible_partial")


@unittest.skipUnless(GO, "Go >=1.26 is required for admission integration controls; set POSTSCA_GO")
class AdmissionIntegrationTests(unittest.TestCase):
    def test_admission_reuse_and_refusals_preserve_active_analysis(self):
        with tempfile.TemporaryDirectory(prefix=".admission-integration-", dir=ROOT) as directory:
            work = Path(directory)
            package = extract_package(work)
            store = work / "store"

            def admit(name):
                output = work / (name + ".json")
                result = subprocess.run([sys.executable, "-m", "postsca", "admit", "--package", str(package),
                                         "--profiles", str(store), "--out", str(output)], cwd=ROOT,
                                        capture_output=True, timeout=60)
                return result, output

            def analyze(variant, name, expected):
                output = work / (name + ".json")
                result = subprocess.run([
                    sys.executable, "-m", "postsca", "analyze", "--sca-format", "cyclonedx-json",
                    "--sca", str(ROOT / "tests/fixtures/sca-evidence/trivy-yaml-http.cdx.json"), "--profiles", str(store),
                    "--project", str(ROOT / "tests/fixtures/yaml" / variant), "--go", str(GO), "--out", str(output),
                ], cwd=ROOT, capture_output=True, timeout=240)
                self.assertEqual(result.returncode, 0, result.stderr.decode(errors="replace"))
                document = read_json(output)
                self.assertEqual(document["analysis"]["technical_result"]["status"], "COMPLETE")
                row = next(row for row in document["analysis"]["findings"]
                           if resolve_pointer(document, row["finding_ref"])["cve"] == "CVE-2019-11254")
                self.assertEqual(row["profile"]["profile_id"], EXPECTED_ID)
                self.assertEqual(row["profile"]["revision"], 1)
                self.assertEqual(row["profile"]["sha256"], EXPECTED_SHA)
                self.assertEqual(row["cve_result"]["verdict"], expected)
                return output.read_bytes()

            result, _ = admit("admitted")
            self.assertEqual(result.returncode, 0, result.stderr.decode(errors="replace"))
            before = {p.relative_to(store).as_posix(): p.read_bytes() for p in store.rglob("*") if p.is_file()}
            index = read_json(store / "index.json")
            self.assertEqual(len(index["active"]), 1)
            entry = index["active"][0]
            self.assertEqual(entry["profile_id"], EXPECTED_ID)
            self.assertEqual(entry["revision"], 1)
            self.assertEqual((store / entry["path"]).read_bytes(), (package / "drafts/profile.json").read_bytes())

            first = analyze("http", "yplus-one", "EXPLOITATION_POSSIBLE")
            result, _ = admit("admitted-repeat")
            self.assertEqual(result.returncode, 0, result.stderr.decode(errors="replace"))
            self.assertEqual(before, {p.relative_to(store).as_posix(): p.read_bytes() for p in store.rglob("*") if p.is_file()})
            second = analyze("http", "yplus-two", "EXPLOITATION_POSSIBLE")
            assert_repeated_analysis(self, first, second)
            analyze("literal", "yminus", "UNKNOWN")

            profile_path = package / "drafts/profile.json"
            report_path = package / "reports/verification.json"
            profile_bytes = profile_path.read_bytes()
            report_bytes = report_path.read_bytes()
            for mutation in ("profile", "negative-decision", "missing-decision"):
                with self.subTest(refusal=mutation):
                    profile_path.write_bytes(profile_bytes)
                    report_path.write_bytes(report_bytes)
                    if mutation == "profile":
                        profile_path.write_bytes(profile_bytes + b"\n")
                    else:
                        report = json.loads(report_bytes)
                        if mutation == "negative-decision":
                            report["gates"]["recommendation"] = "draft_only"
                        else:
                            report["gates"].pop("recommendation")
                        write_json(report_path, report)
                    result, output = admit("refused-" + mutation)
                    self.assertNotEqual(result.returncode, 0, result.stdout.decode(errors="replace"))
                    self.assertTrue(output.is_file(), "Refusal must have a machine-readable decision")
                    rejection = read_json(output)
                    self.assertEqual(rejection["admission_version"], 1)
                    self.assertEqual(rejection["status"], "rejected")
                    self.assertIs(rejection["activation_allowed"], False)
                    for key, name in (("profile_sha256", "drafts/profile.json"),
                                      ("report_sha256", "reports/verification.json"),
                                      ("manifest_sha256", "package-manifest.json")):
                        self.assertEqual(rejection[key], hashlib.sha256((package / name).read_bytes()).hexdigest())
                    self.assertEqual(before, {p.relative_to(store).as_posix(): p.read_bytes() for p in store.rglob("*") if p.is_file()})
                    analyze("http", "after-" + mutation, "EXPLOITATION_POSSIBLE")
