"""End-to-end attachment, identity, provenance and isolation of a target context."""
import argparse
import hashlib
import json
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import unittest

from tests.test_operation_contract import GO, ROOT


FIXTURE = ROOT / "tests/fixtures/stage4-config"
RECORD = None
CACHE = None


@unittest.skipUnless(GO, "A real Go build is required for external context correlation")
class ContextTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        tmp = tempfile.TemporaryDirectory()
        cls.addClassCleanup(tmp.cleanup)
        cls.folder = RECORD or Path(tmp.name)
        cls.folder.mkdir(parents=True, exist_ok=True)
        record = [sys.executable, "scripts/record-target-context.py", "--project", str(FIXTURE / "app"),
                  "--configuration-id", "review", "--go", str(GO), "--out", str(cls.folder / "identity.json")]
        if CACHE:
            record += ["--cache", str(CACHE)]
        proc = subprocess.run(record, cwd=ROOT, capture_output=True, timeout=240)
        if proc.returncode:
            raise AssertionError(proc.stderr.decode(errors="replace"))
        cls.empty = json.loads((cls.folder / "identity.json").read_bytes())

    def analyze(self, label, document, *, valid=True, fixed=False, project=None, package=".", require_present=True):
        ctx, out = (self.folder / (label + suffix) for suffix in ("-context.json", "-report.json"))
        ctx.write_bytes(document if isinstance(document, bytes) else json.dumps(document, indent=2).encode())
        args = [sys.executable, "-m", "postsca", "analyze", "--sca-format", "cyclonedx-json",
                "--sca", "tests/fixtures/sca-evidence/trivy-yaml-http.cdx.json" if fixed else str(FIXTURE / "input.cdx.json"),
                "--profiles", "tests/fixtures/registry" if fixed else str(FIXTURE / "profiles"),
                "--project", str(project or ("tests/fixtures/yaml/fixed" if fixed else FIXTURE / "app")), "--package", package,
                "--go", str(GO), "--configuration-id", "review", "--context", str(ctx), "--out", str(out)]
        if CACHE:
            args += ["--cache", str(CACHE)]
        proc = subprocess.run(args, cwd=ROOT, capture_output=True, timeout=240)
        self.assertEqual(proc.returncode, 0 if valid else 2, proc.stderr)
        if RECORD:
            (self.folder / (label + "-command.json")).write_text(json.dumps(
                {"argv": args, "exit_code": proc.returncode}, indent=2) + "\n", encoding="utf-8")
        a = json.loads(out.read_bytes())["analysis"]
        info = a["context"]
        self.assertEqual(info["sha256"], hashlib.sha256(ctx.read_bytes()).hexdigest())
        self.assertEqual(info["status"], "matched" if valid else "invalid")
        self.assertEqual(a["technical_result"]["status"], "COMPLETE" if valid else "ERROR")
        if not valid:
            self.assertIn(info["diagnostic"], a["technical_result"]["diagnostics"])
        if fixed:
            selected, = [r for r in a["findings"] if r["profile"]["status"] == "selected"]
            self.assertEqual(selected["cve_result"]["reason_code"], "version_not_affected")
            self.assertEqual(selected["cve_result"]["verdict"], "EXCLUDED")
        else:
            for scenario in a["findings"][0]["scenarios"]:
                present, = [r for r in scenario["condition_results"] if r["condition_id"] == "present"]
                if require_present:
                    self.assertEqual(present["value"], "TRUE")
                self.assertEqual(present["snapshot_id"], a["snapshot_id"])
                for ev in present["basis"]["evidence"]:
                    self.assertEqual(hashlib.sha256(Path(ev["file"]).read_bytes()).hexdigest(), ev["sha256"])
            sessions = [c for c in a["commands"] if "--session" in c["command"]]
            self.assertEqual(len(sessions), 1)
            self.assertEqual(sum(e["event"] == "project_load" for e in sessions[0]["events"]), 1)
        return a

    def test_receipt_has_provenance_and_two_snapshot_names(self):
        identity = {k: self.empty[k] for k in ("target_id", "build_id", "configuration_id", "snapshot_id")}
        target = {"origin": "target", "source": "unit-deployment", "locator": "manifest#mode"}
        host = {"origin": "analyzer_host", "source": "local-config", "locator": "unit#mode"}
        linked = {**host, "target_link": {**identity, "relation": "same_property_value",
                                         "source": "deployment record", "locator": "definition#same-mode"}}
        rows = [{"id": str(i), "root": "deployment", "path": ["mode"], "value": "office", "provenance": p}
                for i, p in enumerate((target, host, linked))]
        raw = json.dumps({**self.empty, "values": rows}).replace('"office"', "0.30000000000000001").encode()
        analysis = self.analyze("matched", raw)
        info = analysis["context"]
        self.assertEqual(info["analyzed_target"], identity)
        self.assertNotEqual(info["snapshot_id"], analysis["snapshot_id"])
        self.assertEqual(info["session_snapshot_id"], analysis["snapshot_id"])
        self.assertEqual([r["eligible"] for r in info["values"]], [True, False, True])
        for i, row in enumerate(info["values"]):
            self.assertEqual(row["pointer"], f"/values/{i}")
            self.assertEqual(row["value_json"], "0.30000000000000001")
            self.assertEqual(row["provenance"], rows[i]["provenance"])

    def test_all_four_identity_fields_are_compared(self):
        for field in ("target_id", "build_id", "snapshot_id", "configuration_id"):
            with self.subTest(field=field):
                a = self.analyze("foreign-" + field, {**self.empty, field: "other"}, valid=False)
                self.assertIn("/" + field, a["context"]["diagnostic"]["message"])
                self.assertEqual(a["context"]["analyzed_target"][field], self.empty[field])

    def test_bad_bytes_leave_independent_build_evidence(self):
        self.analyze("broken", b'{"protocol_version":', valid=False)
        self.analyze("broken-fixed", b"\xff", valid=False, fixed=True)
        self.analyze("broken-escape", {**self.empty, "target_id": "\ud800"}, valid=False)

    def test_recording_requires_one_identifiable_executable(self):
        with tempfile.TemporaryDirectory() as tmp:
            project = Path(tmp) / "multi"
            shutil.copytree(FIXTURE / "app", project)
            other = project / "other"
            other.mkdir()
            (other / "main.go").write_text("package main\nfunc main() {}\n", encoding="utf-8")
            analysis = self.analyze("multiple-executables", self.empty, project=project, package="./...", valid=False)
            self.assertIn("identify the selected target binary", analysis["context"]["diagnostic"]["message"])
        analysis = self.analyze("library-only", self.empty, package="./panel", valid=False, require_present=False)
        self.assertIn("one selected executable", analysis["context"]["diagnostic"]["message"])
        self.assertEqual([d["code"] for d in analysis["technical_result"]["diagnostics"]],
                         ["external_observation_invalid"])


if __name__ == "__main__":
    parser = argparse.ArgumentParser(add_help=False)
    parser.add_argument("--record", type=Path)
    parser.add_argument("--cache", type=Path)
    args, rest = parser.parse_known_args()
    RECORD = args.record.resolve() if args.record else None
    CACHE = args.cache.resolve() if args.cache else None
    unittest.main(argv=[__file__, *rest])
