"""Check the selected manual revision and its source attribution without activating it."""
import argparse
import hashlib
import json
from pathlib import Path
import runpy
import subprocess
import sys
import tempfile
import unittest

from tests.test_admission import extract_package
from tests.test_prepare import ROOT, resolve_pointer


REVIEW_STORE = Path("tests/fixtures/yaml-profile-review/profiles")
REPORTS = None
INDEX_SHA256 = "279ce41a393ee4659da30cd78b2c5c6fa7a38cf92f73dba207fc51b5695e2947"
PROFILE_SHA256 = {
    1: "b8e4ab497b50ad392d846c2ac1a8b2c39778778107ef5db67e6dd0d197bec5b1",
    2: "3a14cb2766fb91e13d8a26140953fd29568a9455947505952164b3dcf1d71fd0",
    3: "9de5daff473837fea1f8f5259655ea6c908a2e42d9aa6865e973d2392575e729",
}


def sha(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def document(path):
    return json.loads(path.read_bytes())


def write(path, value):
    path.write_text(json.dumps(value, ensure_ascii=False, indent=2) + "\n", encoding="utf-8", newline="\n")


class YAMLProfileSourceReviewTests(unittest.TestCase):
    def test_old_and_proposed_manual_revisions_select_from_their_own_stores(self):
        with tempfile.TemporaryDirectory() as tmp:
            dest = REPORTS or Path(tmp)
            dest.mkdir(parents=True, exist_ok=True)
            runs = []
            for revision, store in ((2, Path("tests/fixtures/registry")), (3, REVIEW_STORE)):
                with self.subTest(revision=revision):
                    output = dest / f"prepared-r{revision}.json"
                    argv = [sys.executable, "-m", "postsca", "prepare", "--sca-format", "cyclonedx-json",
                            "--sca", "tests/fixtures/sca-evidence/trivy-yaml-http.cdx.json", "--profiles", str(store),
                            "--out", str(output)]
                    child = subprocess.run(argv, cwd=ROOT, capture_output=True, timeout=45)
                    self.assertEqual(child.returncode, 0, child.stderr)
                    findings = document(output)["findings"]
                    row, = [r for r in findings if r["cve"] == "CVE-2019-11254"]
                    self.assertEqual(row["component_name"], "gopkg.in/yaml.v2")
                    selected = row["profile"]
                    path = ROOT / selected["path"]
                    self.assertEqual(selected["status"], "selected")
                    self.assertEqual(path, ROOT / store / "CVE-2019-11254" / f"{revision}.json")
                    self.assertEqual((selected["revision"], selected["sha256"], sha(path)),
                                     (revision, PROFILE_SHA256[revision], PROFILE_SHA256[revision]))
                    runs.append({"command":argv, "cwd":str(ROOT), "exit_code":child.returncode,
                                 "selected":selected, "output":output.name, "sha256":sha(output)})
            if REPORTS:
                write(dest / "prepare-runs.json", runs)
        self.assertEqual(sha(ROOT / "tests/fixtures/registry/CVE-2019-11254/1.json"), PROFILE_SHA256[1])
        self.assertEqual(sha(ROOT / "tests/fixtures/registry/index.json"), INDEX_SHA256)

    def test_only_evidentiary_attribution_changed_and_both_citations_resolve(self):
        old = document(ROOT / "tests/fixtures/registry/CVE-2019-11254/2.json")
        new = document(ROOT / REVIEW_STORE / "CVE-2019-11254/3.json")
        pointer = "/scenarios/0/conditions/1"
        previous = resolve_pointer(old, pointer)
        current = resolve_pointer(new, pointer)
        self.assertEqual((current["id"], current["parameters"]["extent"]), ("controlled", "choose"))
        self.assertEqual(previous["support"]["basis"], "stated")
        self.assertEqual(current["support"]["basis"], "derived")
        self.assertEqual(current["support"]["evidence"],
                         [{"source":"go_db", "locator":"fragment:db.description"},
                          {"source":"advisory", "locator":"fragment:advisory.impact"}])
        self.assertNotEqual(previous["support"]["rationale"], current["support"]["rationale"])
        old.update(revision=new["revision"], updated_on=new["updated_on"])
        previous["support"] = current["support"]
        self.assertEqual(old, new)

        # Use the package's own excerpt reconstruction and hash rules, in read-only mode.
        archive_dir = tempfile.TemporaryDirectory()
        self.addCleanup(archive_dir.cleanup)
        package = extract_package(Path(archive_dir.name))
        verifier_class = runpy.run_path(str(package / "tools/verify_package.py"))["Verifier"]
        verifier = verifier_class()
        verifier.verify_sources(document(package / "sources.json"))
        verifier.verify_fragments(document(package / "fragments.json"))
        self.assertTrue(all(check["status"] == "passed" for check in verifier.checks), verifier.checks)
        for citation in current["support"]["evidence"]:
            identifier = citation["locator"].removeprefix("fragment:")
            fragment = verifier.fragments[identifier]
            self.assertEqual(fragment["source_id"], citation["source"])
        self.assertEqual(verifier.fragments["db.description"]["locator"]["pointer"], "/details")
        if REPORTS:
            REPORTS.mkdir(parents=True, exist_ok=True)
            write(REPORTS / "source-checks.json", {"scope":"local source and fragment integrity",
                  "sources":len(verifier.sources), "fragments":len(verifier.fragments),
                  "profile_sha256":PROFILE_SHA256[3], "changed_condition_pointer":pointer,
                  "cited_fragments":current["support"]["evidence"], "checks":verifier.checks})


if __name__ == "__main__":
    parser = argparse.ArgumentParser(add_help=False)
    parser.add_argument("--record", type=Path)
    options, remaining = parser.parse_known_args()
    REPORTS = options.record.resolve() if options.record else None
    unittest.main(argv=[__file__, *remaining])
