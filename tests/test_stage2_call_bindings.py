"""Two predicates about arguments of one profiled call in a real Go build."""
import argparse
import hashlib
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

from postsca.planner import _call_candidates
from tests.test_operation_contract import GO, ROOT
from tests.test_prepare import resolve_pointer


FIXTURE = Path("tests/fixtures/stage2-call-bindings")
RECORD = None


class SiteKeyTests(unittest.TestCase):
    def test_reuse_requires_the_same_binding_snapshot_bytes_and_physical_position(self):
        site = {"file": "main.go", "line": 7, "column": 5, "sha256": "0" * 64}

        def observation(identifier, *, binding="target", snapshot="build", **location):
            return {"value": "TRUE", "condition_id": identifier, "request_id": identifier,
                    "operation_binding": binding, "snapshot_id": snapshot,
                    "basis": {"code": "typed_argument_match", "evidence": [dict(site, **location)]}}

        rows = [observation("first"), observation("other-binding", binding="other"),
                observation("other-snapshot", snapshot="build2"), observation("other-file", file="another.go"),
                observation("different-bytes", sha256="f" * 64), observation("next-call-on-line", column=17),
                observation("same-site")]
        facts = [set(case["facts"]) for case in _call_candidates(rows)]
        self.assertEqual(facts, [{"first", "same-site"}, {"other-binding"}, {"other-snapshot"},
                                 {"other-file"}, {"different-bytes"}, {"next-call-on-line"}])


@unittest.skipUnless(GO, "Go is required for the two call identity controls")
class CallBindingTests(unittest.TestCase):
    def analyze(self, variant, *extra):
        source = ROOT / FIXTURE / "app" / f"{variant}.go"
        with tempfile.TemporaryDirectory() as temporary:
            out = (RECORD or Path(temporary)) / f"{variant}.json"
            argv = [sys.executable, "-m", "postsca", "analyze", "--project", str(FIXTURE / "app"),
                    "--sca-format", "cyclonedx-json", "--sca", str(FIXTURE / "input.cdx.json"),
                    "--profiles", str(FIXTURE / "profiles"), "--go", str(GO), "--out", str(out), *extra]
            run = subprocess.run(argv, cwd=ROOT, capture_output=True, timeout=240)
            if RECORD:
                (RECORD / f"{variant}-command.json").write_text(
                    json.dumps({"argv": argv, "exit_code": run.returncode}, ensure_ascii=False, indent=2) + "\n",
                    encoding="utf-8")
            self.assertEqual(run.returncode, 0, (run.stderr, out.read_text("utf-8") if out.exists() else None))
            analysis = json.loads(out.read_bytes())["analysis"]
        self.assertEqual(analysis["technical_result"]["status"], "COMPLETE")
        finding, = analysis["findings"]
        self.assertEqual(finding["profile"]["profile_id"], "synthetic:same-comparison-call")
        self.assertEqual(finding["applicability"]["value"], "TRUE")
        self.assertEqual(finding["cve_result"]["verdict"], "UNKNOWN")
        scenario, = finding["scenarios"]
        self.assertEqual(scenario["verdict"], "UNKNOWN")
        rows = {r["request_id"]: r for r in scenario["condition_results"]}
        self.assertEqual({r["condition_id"] for r in rows.values()}, {"first_argument", "second_argument"})
        source_bytes = source.read_bytes()
        for row in rows.values():
            self.assertEqual((row["status"], row["basis"]["code"]), ("TRUE", "typed_argument_match"))
            self.assertEqual(row["operation_binding"], "compare")
            self.assertEqual(row["selected_handler"], "data_property.string_argument")
            self.assertEqual(row["snapshot_id"], analysis["snapshot_id"])
            point, = row["basis"]["evidence"]
            self.assertEqual((Path(point["file"]), point["sha256"]), (source, hashlib.sha256(source_bytes).hexdigest()))
            line = source_bytes.splitlines()[point["line"] - 1]
            self.assertEqual(line[:point["column"] - 1].strip(), b"govalidator.Contains")
            self.assertEqual(line[point["column"] - 1:point["column"]], b"(")

        for candidate in scenario["candidates"]:
            self.assertEqual(candidate["operation_binding"], "compare")
            self.assertEqual(candidate["joint_feasibility"], "UNKNOWN")
            for condition, fact in candidate["facts"].items():
                row = rows[fact["request_id"]]
                self.assertEqual(row["condition_id"], condition)
                evidence = resolve_pointer(row, fact["evidence_pointer"])
                self.assertEqual(candidate["snapshot_id"], row["snapshot_id"])
                for key in ("file", "sha256", "line", "column"):
                    self.assertEqual(evidence[key], candidate["call"][key])
        return scenario["candidates"]

    def test_separate_comparisons_do_not_satisfy_the_shared_operation_binding(self):
        left, right = self.analyze("split")
        self.assertEqual([set(c["facts"]) for c in (left, right)], [{"first_argument"}, {"second_argument"}])
        self.assertNotEqual(left["call"]["line"], right["call"]["line"])
        self.assertEqual((left["logic"], right["logic"]), ("UNKNOWN", "UNKNOWN"))

    def test_both_arguments_belong_to_the_same_comparison(self):
        candidate, = self.analyze("shared", "--tags", "samecall")
        self.assertEqual(set(candidate["facts"]), {"first_argument", "second_argument"})
        self.assertEqual(candidate["logic"], "TRUE")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(add_help=False)
    parser.add_argument("--record", type=Path)
    options, remaining = parser.parse_known_args()
    if options.record:
        RECORD = options.record.resolve()
        RECORD.mkdir(parents=True, exist_ok=True)
    unittest.main(argv=[__file__, *remaining])
