"""Two alternatives on one call, in both orders, in complete and interrupted CLI runs."""
import argparse
from hashlib import sha256
import json
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import unittest

from tests.test_operation_contract import GO, ROOT
from tests.test_planner_eof import invoke_cutoff, save
from tests.test_prepare import resolve_pointer


FIXTURE = ROOT / "tests/fixtures/planner-any"
APP = FIXTURE / "app"
SCA = FIXTURE / "input.cdx.json"
RECORD = None


@unittest.skipUnless(GO, "The alternatives control requires a Go toolchain")
class AlternativePlannerTests(unittest.TestCase):
    def exercise(self, reverse, interrupted, *, unsupported=False, integer=False):
        order = "reachable-first" if reverse else "present-first"
        if unsupported:
            order = "unsupported-first" if reverse else "present-before-unsupported"
        elif integer:
            order = "integer-first" if reverse else "present-before-integer"
        mode = "eof" if interrupted else "complete"
        with tempfile.TemporaryDirectory(prefix="planner-any-") as temp:
            directory = Path(temp) if RECORD is None else RECORD / f"{order}-{mode}"
            directory.mkdir(parents=True, exist_ok=True)
            store = directory / "profiles"
            shutil.copytree(FIXTURE / "profiles", store)
            path = store / "alternatives/1.json"
            profile = json.loads(path.read_bytes())
            scenario = profile["scenarios"][0]
            alternate_id = "is_reachable"
            if unsupported or integer:
                alternate_id = "size_equals_three"
                scenario["bindings"].append({"id": "size", "kind": "value", "description": "Semaphore capacity.",
                                             "selector": {"kind": "argument", "of": "target", "index": 0}})
                scenario["conditions"][1].update(id=alternate_id, kind="data_property", parameters={
                    "subject": "size", "feature": "value.integer", "operator": "eq",
                    "expected": {"literal": 3}, "at": "target", "interpretation": "feasible" if unsupported else "actual"})
                scenario["logic"]["any"][1] = {"condition": alternate_id}
            if reverse:
                scenario["conditions"].reverse()
                scenario["logic"]["any"].reverse()
            if reverse or unsupported or integer:
                save(path, profile)
            if interrupted:
                # The planner checks linked operations before completing is_present.
                proc, report, journal = invoke_cutoff(APP, store, SCA, directory, record=RECORD is not None,
                                                      close_after="executable-scope")
            else:
                output = directory / "analyzed.json"
                argv = [sys.executable, "-m", "postsca", "analyze", "--sca-format", "cyclonedx-json",
                        "--sca", str(SCA), "--profiles", str(store), "--project", str(APP), "--package", ".",
                        "--go", str(GO), "--out", str(output)]
                proc = subprocess.run(argv, cwd=ROOT, capture_output=True, timeout=240)
                if RECORD is not None:
                    save(directory / "run.json", {"cwd": str(ROOT), "argv": argv, "exit_code": proc.returncode,
                                                 "stderr": proc.stderr.decode("utf-8", errors="replace")})
                self.assertTrue(output.is_file(), proc.stderr.decode("utf-8", errors="replace"))
                report = json.loads(output.read_bytes())
            analysis = report["analysis"]
            self.assertEqual(proc.returncode, 2 if interrupted else 0, analysis["technical_result"])
            self.assertEqual(analysis["technical_result"]["status"], "ERROR" if interrupted else "COMPLETE")
            finding, = analysis["findings"]
            applicability = finding["applicability"]
            self.assertEqual(applicability["value"], "TRUE")
            self.assertEqual((applicability["selected_module"]["Path"], applicability["selected_module"]["Version"]),
                             ("golang.org/x/sync", "v0.24.0"))
            alternatives, *probes = finding["scenarios"]
            observations = alternatives["condition_results"]
            self.assertEqual([r["condition_id"] for r in observations],
                             [n["condition"] for n in profile["scenarios"][0]["logic"]["any"]])
            by_id = {r["condition_id"]: r for r in observations}
            positive, alternate = by_id["is_present"], by_id[alternate_id]
            self.assertEqual((positive["value"], positive["completion"], positive["basis"]["code"]),
                             ("TRUE", "completed", "typed_call_present"))
            if unsupported:
                expected = ("UNKNOWN", "completed", "unsupported")
            elif integer:
                expected = ("TRUE", "completed", "property_value_known")
            elif interrupted and not reverse:
                expected = ("UNKNOWN", "interrupted", "check_interrupted")
            else:
                expected = ("TRUE", "completed", "reachable_call_chain")
            self.assertEqual((alternate["value"], alternate["completion"], alternate["basis"]["code"]), expected)
            candidate, = alternatives["candidates"]
            self.assertEqual(candidate["logic"], "TRUE")
            self.assertEqual(candidate["applicability"], "TRUE")
            self.assertEqual(candidate["joint_feasibility"], "UNKNOWN")
            self.assertEqual(candidate["verdict"], "UNKNOWN")
            self.assertEqual(finding["cve_result"]["verdict"], "UNKNOWN")
            call, = positive["basis"]["evidence"]
            for row in observations:
                fact = candidate["facts"][row["condition_id"]]
                self.assertEqual((fact["request_id"], fact["value"]), (row["request_id"], row["value"]))
                if row["value"] == "TRUE":
                    site = resolve_pointer(row, fact["evidence_pointer"])
                    # In a reachability chain the target is the final edge; all other
                    # coordinates are its callers and must not anchor the candidate.
                    anchor = -1 if row["basis"]["code"] == "reachable_call_chain" else 0
                    self.assertEqual(site, row["basis"]["evidence"][anchor])
                    for key in ("file", "line", "column", "sha256", "function"):
                        self.assertEqual((site[key], candidate["call"][key]), (call[key], call[key]))
                else:
                    self.assertEqual(fact["reason_code"], row["basis"]["code"])
            self.assertEqual(Path(call["file"]), APP / "main.go")
            source = (APP / "main.go").read_bytes()
            self.assertEqual(call["sha256"], sha256(source).hexdigest())
            line = source.splitlines()[call["line"] - 1]
            self.assertTrue(line[:call["column"] - 1].endswith(b"semaphore.NewWeighted"))
            self.assertEqual(line[call["column"] - 1:call["column"]], b"(")
            rows = list(observations)
            if interrupted and alternate["completion"] == "interrupted":
                self.assertEqual(probes, [])
                unfinished = alternate
            else:
                probe, = probes
                later, = probe["condition_results"]
                rows.append(later)
                self.assertEqual(later["condition_id"], "second_present")
                if interrupted:
                    unfinished = later
                else:
                    self.assertEqual((later["value"], later["completion"], later["basis"]["code"]),
                                     ("FALSE", "completed", "typed_call_absent"))
            for row in [*rows, candidate]:
                self.assertEqual(row["snapshot_id"], analysis["snapshot_id"])
            self.assertEqual(len({r["request_id"] for r in rows}), len(rows))
            if interrupted:
                self.assertEqual((unfinished["value"], unfinished["completion"], unfinished["basis"]["code"]),
                                 ("UNKNOWN", "interrupted", "check_interrupted"))
                confirmed = [row for row in observations if row["value"] == "TRUE"]
                self.assertEqual([r["event"] for r in journal],
                                 ["helper_started", "forwarded", *(["forwarded"] * len(confirmed)),
                                  "forwarded", "helper_closed_after_response", "helper_closed_before_response"])
                for row, event in zip(confirmed, journal[2:-3], strict=True):
                    for key, value in event["response"].items():
                        self.assertEqual(row[key], value)
                self.assertEqual(journal[-4]["response"]["request_id"], positive["request_id"])
                scope = journal[-3]["response"]
                self.assertEqual(scope["request_id"], "executable-scope")
                self.assertEqual(scope["snapshot_id"], positive["snapshot_id"])
                self.assertEqual(journal[-2]["request_id"], scope["request_id"])
                self.assertEqual(journal[-2]["exit_code"], 0)
                self.assertEqual(journal[-1]["request_id"], unfinished["request_id"])
                self.assertEqual(journal[-1]["snapshot_id"], unfinished["snapshot_id"])

    def test_complete_both_orders(self):
        for reverse in (False, True):
            with self.subTest(reverse=reverse):
                self.exercise(reverse, interrupted=False)

    def test_eof_after_confirmed_alternative_both_orders(self):
        for reverse in (False, True):
            with self.subTest(reverse=reverse):
                self.exercise(reverse, interrupted=True)

    def test_any_with_unimplemented_feasible_property_preserves_positive_alternative(self):
        for reverse in (False, True):
            with self.subTest(reverse=reverse):
                self.exercise(reverse, interrupted=False, unsupported=True)

    def test_any_with_actual_integer_property_uses_the_same_call(self):
        for reverse in (False, True):
            with self.subTest(reverse=reverse):
                self.exercise(reverse, interrupted=False, integer=True)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(add_help=False)
    parser.add_argument("--record", type=Path, help="write real CLI reports into a fresh directory")
    options, rest = parser.parse_known_args()
    RECORD = options.record.resolve() if options.record else None
    unittest.main(argv=[__file__, *rest])
