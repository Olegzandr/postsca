"""Real CLI controls for configuration scoped to one target and build."""
import argparse
import hashlib
import json
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import unittest

from postsca.go_runner import GoRunner
from postsca.target_context import context_identity
from postsca.wire_protocol import validate_response
from tests.stage4_cli import write_json
from tests.test_operation_contract import GO, ROOT


FIXTURES = ROOT / "tests/fixtures/stage5-environment"
RECORD = None
EXPECTED = dict(present="TRUE", theme_ok="TRUE", theme_other="FALSE", source_absent="UNKNOWN",
                duplicates="TRUE", conflict="UNKNOWN", compare_members="TRUE", host_only="UNKNOWN",
                host_linked="TRUE", target_build="TRUE", runtime_cgo_missing="UNKNOWN",
                build_conflict="UNKNOWN")


@unittest.skipUnless(GO, "Target-context controls require Go")
class EnvironmentTest(unittest.TestCase):
    def check_target(self, name, output, switch=False):
        fixture = FIXTURES / name
        app = fixture / "app"
        runner = GoRunner(app, go=GO)
        identity = context_identity(runner)
        values = json.loads((fixture / "observations.json").read_bytes())
        linked = next(v for v in values if v["id"] == "verified-host")
        linked["provenance"]["target_link"] = {
            **identity, "relation": "same_property_value", "source": "synthetic fixture recorder",
            "locator": f"tests/fixtures/stage5-environment/{name}/observations.json#/8"}
        label = name + ("-switch" if switch else "")
        out = output / label
        out.mkdir(parents=True, exist_ok=True)
        context = out / "context.json"
        write_json(context, {"protocol_version": "2.0.0", **identity, "values": values})
        fixture_sha = hashlib.sha256(context.read_bytes()).hexdigest()
        store = fixture / "profiles"
        expected = EXPECTED.copy()
        if switch:
            store = out / "profiles"
            shutil.copytree(fixture / "profiles", store, dirs_exist_ok=True)
            path = store / "context/1.json"
            profile = json.loads(path.read_bytes())
            selected = next(b for b in profile["scenarios"][0]["bindings"] if b["id"] == "theme")
            selected["selector"]["key"]["literal"] = "missing"
            write_json(path, profile)
            expected.update(theme_ok="UNKNOWN", theme_other="UNKNOWN")
        report_path = out / "analysis.json"
        argv = [sys.executable, "-m", "postsca", "analyze", "--sca-format", "cyclonedx-json",
                "--sca", str(fixture / "input.cdx.json"), "--profiles", str(store), "--project",
                str(app), "--package", ".", "--go", str(GO), "--context", str(context), "--out", str(report_path)]
        run = subprocess.run(argv, cwd=ROOT, capture_output=True, timeout=300)
        if RECORD:
            write_json(out / "command.json", {"argv": argv, "exit_code": run.returncode})
        self.assertEqual(run.returncode, 0, report_path.read_text(encoding="utf-8")[-9000:]
                         if report_path.is_file() else run.stderr)
        analysis = json.loads(report_path.read_bytes())["analysis"]
        self.assertEqual(analysis["technical_result"]["status"], "COMPLETE")
        finding, = analysis["findings"]
        self.assertEqual(finding["profile"]["status"], "selected", finding["profile"])
        scenario, = finding["scenarios"]
        rows = {row["condition_id"]: row for row in scenario["condition_results"]}
        self.assertEqual(set(rows), set(expected))
        self.assertEqual(len({row["request_id"] for row in rows.values()}), len(rows))
        for cid, status in expected.items():
            with self.subTest(app=name, switch=switch, cid=cid):
                row = rows[cid]
                self.assertEqual(row["value"], status, row["basis"])
                self.assertEqual(row["snapshot_id"], analysis["snapshot_id"])
                if cid == "present":
                    evidence, = row["basis"]["evidence"]
                    source = Path(evidence["file"])
                    raw = source.read_bytes()
                    self.assertEqual(source.resolve(), (app / "main.go").resolve())
                    self.assertEqual(evidence["sha256"], hashlib.sha256(raw).hexdigest())
                    self.assertEqual(raw.splitlines()[evidence["line"]-1][evidence["column"]-1:], b"()")
                    continue
                self.assertEqual(row["selected_handler"], "environment.context_value")
                request = row["request"]
                self.assertEqual(request["request_id"], row["request_id"])
                self.assertEqual(request["snapshot_id"], analysis["snapshot_id"])
                self.assertEqual(request["external_refs"], [
                    {"kind": "context", "sha256": fixture_sha, "snapshot_id": analysis["snapshot_id"]}])
                validate_response({k: row[k] for k in ("protocol_version", "request_id", "snapshot_id",
                                                       "status", "basis")}, request)
                for ref in row["basis"].get("observations", []):
                    self.assertEqual(ref["sha256"], fixture_sha)
                    self.assertRegex(ref["pointer"], r"^/values/[0-9]+$")
                    self.assertTrue(values[int(ref["pointer"].split("/")[-1])]["provenance"]["locator"])
        def pointers(cid):
            return [ref["pointer"] for ref in rows[cid]["basis"]["observations"]]
        self.assertEqual(pointers("duplicates"), ["/values/3", "/values/4"])
        self.assertEqual(pointers("conflict"), ["/values/5", "/values/6"])
        self.assertEqual(pointers("compare_members"), ["/values/1", "/values/2"])
        self.assertEqual(pointers("host_linked"), ["/values/8"])
        self.assertEqual(pointers("build_conflict"), ["/values/9"])
        for cid, key in [("target_build", "CGO_ENABLED"), ("build_conflict", "GOOS")]:
            self.assertEqual(rows[cid]["basis"]["build_parameters"], [key])
            self.assertTrue(analysis["build"][key])
        if RECORD:
            write_json(out / "checked.json", {cid: {"expected": expected[cid], "actual": row["value"],
                       "basis": row["basis"], "request_id": row["request_id"], "snapshot_id": row["snapshot_id"]}
                       for cid, row in rows.items()})

    def test_two_target_programs_and_profile_switch(self):
        with tempfile.TemporaryDirectory() as tmp:
            output = RECORD or Path(tmp)
            for name, switch in (("reader", False), ("writer", False), ("reader", True)):
                with self.subTest(name=name, switch=switch):
                    self.check_target(name, output, switch)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(add_help=False)
    parser.add_argument("--record", type=Path)
    options, rest = parser.parse_known_args()
    if options.record:
        RECORD = options.record.resolve()
    unittest.main(argv=[__file__, *rest])
