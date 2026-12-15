"""A JSON-escaped lone surrogate is a per-revision error, never a run failure."""
import hashlib
import json
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import unittest

from postsca.admission_store import register_admission
from postsca.admission_validation import validate_admission
from tests.test_admission import ROOT, GO, extract_package, read_json


def write_escaped(path, document):
    path.write_text(json.dumps(document, ensure_ascii=True, indent=2) + "\n", encoding="utf-8")


def corrupt_profile_id(store, profile_path, decision_path):
    profile = read_json(profile_path)
    previous = profile["profile_id"]
    profile["profile_id"] = "\ud800"
    write_escaped(profile_path, profile)
    decision = read_json(decision_path)
    decision["profile_id"] = "\ud800"
    decision["profile_sha256"] = hashlib.sha256(profile_path.read_bytes()).hexdigest()
    write_escaped(decision_path, decision)
    index = read_json(store / "index.json")
    for entry in index["active"]:
        if entry["profile_id"] == previous:
            entry["profile_id"] = "\ud800"
    write_escaped(store / "index.json", index)


def mixed_sca(path):
    # Synthetic union for isolation testing, retaining the scanner's YAML record
    # and the already-labelled synthetic bluemonday finding.
    report = read_json(ROOT / "tests/fixtures/sca-evidence/bluemonday-test.cdx.json")
    yaml = read_json(ROOT / "tests/fixtures/sca-evidence/trivy-yaml-http.cdx.json")
    report["components"].extend(yaml["components"])
    report["vulnerabilities"].extend(v for v in yaml["vulnerabilities"] if v["id"] == "CVE-2019-11254")
    write_escaped(path, report)


class ProfileIdUnicodeTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(prefix=".reader-unicode-", dir=ROOT)
        self.addCleanup(self.temp.cleanup)
        self.work = Path(self.temp.name)
        self.store = self.work / "profiles"
        shutil.copytree(ROOT / "tests/fixtures/registry", self.store)
        package = extract_package(self.work)
        receipt = register_admission(self.store, validate_admission(package))
        self.profile = self.store / receipt["profile_path"]
        corrupt_profile_id(self.store, self.profile, self.store / receipt["decision_path"])
        self.assertIn(b'\\ud800', self.profile.read_bytes())
        self.sca = self.work / "mixed.cdx.json"
        mixed_sca(self.sca)

    def invoke(self, command):
        out = self.work / (command + ".json")
        argv = [sys.executable, "-X", "utf8", "-m", "postsca", command, "--sca-format", "cyclonedx-json",
                "--sca", str(self.sca), "--profiles", str(self.store), "--out", str(out)]
        if command == "analyze":
            argv += ["--project", str(ROOT / "tests/fixtures/bluemonday/plus"), "--go", str(GO)]
        result = subprocess.run(argv, cwd=ROOT, capture_output=True, timeout=180)
        self.assertEqual(result.returncode, 0, result.stderr.decode("utf-8", errors="replace"))
        report = read_json(out)
        bad = next(f for f in report["findings"] if f["cve"] == "CVE-2019-11254")
        good = next(f for f in report["findings"] if f["cve"] == "CVE-2021-42576")
        self.assertEqual(bad["profile"]["status"], "invalid_revision")
        self.assertTrue(any(d["code"] == "invalid_profile_id" and d["pointer"] == "/profile_id"
                            for d in bad["profile"]["diagnostics"]))
        self.assertEqual(good["profile"]["status"], "selected")
        return report, bad, good

    def test_prepare_isolates_surrogate_profile_id_and_returns_json(self):
        self.invoke("prepare")

    @unittest.skipUnless(GO, "Go is required for independent-finding integration")
    def test_analyze_processes_independent_finding_despite_surrogate_id(self):
        report, bad, good = self.invoke("analyze")
        self.assertEqual(report["analysis"]["technical_result"]["status"], "COMPLETE")
        rows = {r["finding_ref"]: r for r in report["analysis"]["findings"]}
        broken = rows["/findings/" + str(report["findings"].index(bad))]
        healthy = rows["/findings/" + str(report["findings"].index(good))]
        self.assertEqual(broken["cve_result"]["verdict"], "UNKNOWN")
        self.assertEqual(broken["scenarios"], [])
        self.assertTrue(healthy["scenarios"])
        # Healthy B+ must still collect its known allowed-elements configuration.
        self.assertTrue(any(c["facts"].get("elements", {}).get("value") == "TRUE"
                            for s in healthy["scenarios"] for c in s["candidates"]))

    def test_invalid_manual_duplicate_ids_never_leak_surrogates_into_diagnostics(self):
        manual = read_json(ROOT / "tests/fixtures/registry/CVE-2021-42576/1.json")
        manual["profile_id"] = "\ud800"
        write_escaped(self.store / "manual-a.json", manual)
        write_escaped(self.store / "manual-b.json", manual)
        self.invoke("prepare")
