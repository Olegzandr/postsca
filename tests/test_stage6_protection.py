"""Compare a fixed native label-validation suite with scoped postsca observations."""
import argparse
from copy import deepcopy
import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

from postsca.go_runner import GoRunner
from postsca.target_context import build_target_binary, context_identity
from postsca.wire_protocol import project_condition, validate_response
from tests.stage4_cli import write_json
from tests.test_operation_contract import GO, ROOT


FIXTURE = ROOT / "tests/fixtures/stage6-protection"
RECORD = None
CACHE = os.environ.get("POSTSCA_TEST_LOCAL_CACHE")
CONFIGURATION = "reserved-label-tests"
EXPECTED = {"ordinary": "TRUE", "incomplete": "UNKNOWN", "ignored": "FALSE", "inverted": "FALSE",
            "other": "FALSE", "changed": "FALSE", "late": "FALSE"}


def digest(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def target_value(ident, key, value, source, locator):
    return {"id": ident, "root": "runtime", "path": ["protection", key], "value": value,
            "provenance": {"origin": "target", "source": source, "locator": locator}}


def record_batch(app, executable, module, scope, raw, incomplete=False):
    # These labels and the complete domain are declared before the binary is run.
    labels = ["amber"] if incomplete else scope["inputs"]
    argv = [str(executable), scope["scope_id"], scope["run_id"], *labels]
    native = subprocess.run(argv, capture_output=True, check=True, timeout=60)
    raw.write_bytes(native.stdout)
    values = [target_value("domain", "scope", scope, "tests/fixtures/stage6-protection/scope.json",
                           "sha256:" + digest(FIXTURE / "scope.json"))]
    records = []
    for n, line in enumerate(native.stdout.splitlines()):
        observed = json.loads(line)
        records.append(observed)
        trial = deepcopy(observed)
        for point in trial["events"]:
            package, sep, filename = point["file"].rpartition("/")
            if not sep or package != module or not filename.endswith(".go") or Path(filename).name != filename:
                raise ValueError("Expected a native trimpath call in the selected demo package")
            point.update(file=filename, package=module, module=module, source_sha256=digest(app / filename))
        values.append(target_value(f"trial-{n}", "trial", trial, raw.name,
                                   f"line {n+1} sha256:" + digest(raw)))
    return values, records, argv


@unittest.skipUnless(GO, "Native Go and the typed snapshot are required for finite label tests")
class ProtectionTests(unittest.TestCase):
    def check_api(self, api):
        with tempfile.TemporaryDirectory() as tmp:
            output = RECORD or Path(tmp)
            output.mkdir(parents=True, exist_ok=True)
            app = FIXTURE / api
            profile = json.loads((FIXTURE / "profiles" / api / "1.json").read_bytes())
            module = profile["components"][0]["name"]
            target_arg = 1 if api == "methods" else 0
            identities = {}
            for case, expected in EXPECTED.items():
                with self.subTest(api=api, case=case):
                    tag = "" if case in ("ordinary", "incomplete") else case
                    if tag not in identities:
                        runner = GoRunner(app, go=GO, tags=[tag] if tag else [], **({"cache": CACHE} if CACHE else {}))
                        identity = context_identity(runner, CONFIGURATION)
                        binary = Path(tmp) / ((tag or "ordinary") + ".exe")
                        self.assertEqual(build_target_binary(runner, binary), identity["build_id"])
                        identities[tag] = (identity, binary)
                    identity, binary = identities[tag]
                    scope = json.loads((FIXTURE / "scope.json").read_bytes())
                    name = api + "-" + case
                    scope["run_id"] = name
                    raw = output / (name + ".native.jsonl")
                    values, records, native_cmd = record_batch(app, binary, module, scope, raw, case == "incomplete")
                    context = output / (name + ".context.json")
                    write_json(context, {"protocol_version": "2.0.0", **identity, "values": values})
                    report = output / (name + ".json")
                    cmd = [sys.executable, "-m", "postsca", "analyze", "--sca-format", "cyclonedx-json",
                           "--sca", str(FIXTURE / (api + ".cdx.json")), "--profiles", str(FIXTURE / "profiles"),
                           "--project", str(app), "--go", str(GO), "--context", str(context),
                           "--configuration-id", CONFIGURATION, "--out", str(report)]
                    if tag:
                        cmd.extend(["--tags", tag])
                    if CACHE:
                        cmd.extend(["--cache", CACHE])
                    proc = subprocess.run(cmd, cwd=ROOT, capture_output=True, timeout=300)
                    if RECORD:
                        write_json(output / (name + ".commands.json"), {"native": native_cmd, "native_exit": 0,
                                   "analyze": cmd, "exit_code": proc.returncode, "build_id": identity["build_id"]})
                    self.assertEqual(proc.returncode, 0, proc.stderr or report.read_bytes()[-5000:])
                    analysis = json.loads(report.read_bytes())["analysis"]
                    finding, = analysis["findings"]
                    self.assertEqual(analysis["technical_result"]["status"], "COMPLETE")
                    self.assertEqual(finding["cve_result"]["verdict"], "UNKNOWN")
                    scenario, = finding["scenarios"]
                    rows = {r["condition_id"]: r for r in scenario["condition_results"]}
                    row = rows["barrier"]
                    self.assertEqual(rows["present"]["value"], "TRUE")
                    self.assertEqual(row["value"], expected, row["basis"])
                    self.assertEqual(row["selected_handler"], "protection.finite_rejection")
                    basis = row["basis"]
                    summary = basis["protection"]
                    self.assertEqual(summary["run_id"], scope["run_id"])
                    self.assertEqual(summary["scope_id"], scope["scope_id"])
                    self.assertEqual(summary["domain"], scope["inputs"])
                    self.assertEqual(row["snapshot_id"], analysis["snapshot_id"])
                    request = row["request"]
                    refs = [{"kind": "context", "snapshot_id": analysis["snapshot_id"], "sha256": digest(context)}]
                    self.assertEqual(request, project_condition(profile, "labels", "barrier",
                        request_id=row["request_id"], snapshot_id=analysis["snapshot_id"], project_ref=request["project_ref"],
                        external_refs=refs))
                    self.assertEqual([c["id"] for c in request["related_conditions"]], ["reserved"])
                    validate_response({k:row[k] for k in ("protocol_version","request_id","snapshot_id","status","basis")}, request)
                    self.assertEqual(basis["observations"], [{"sha256": digest(context), "pointer": f"/values/{n}"}
                                                              for n in range(len(values))])
                    for e in basis["evidence"]:
                        source = Path(e["file"])
                        self.assertEqual(e["sha256"], digest(source))
                        self.assertEqual(source.read_bytes().splitlines()[e["line"]-1][e["column"]-1:e["column"]], b"(")
                    reached = []
                    for recorded, actual in zip(records, summary["cases"], strict=True):
                        self.assertEqual((actual["object_id"], actual["instance_id"], actual["input"]),
                                         (recorded["object_id"], recorded["instance_id"], recorded["input"]))
                        events = {e["kind"]:e for e in recorded["events"]}
                        self.assertEqual(actual["outcome"], events["check"]["results"][0])
                        self.assertEqual(actual["check_step"], events["check"]["step"])
                        self.assertEqual(actual["checked_input"], events["check"]["arguments"][0])
                        self.assertEqual(actual["rejected"], "reject" in events)
                        if "reject" in events:
                            self.assertEqual(actual["reject_step"], events["reject"]["step"])
                        if "operation" in events:
                            value = events["operation"]["arguments"][target_arg]
                            self.assertEqual(actual["operation_input"], value)
                            self.assertEqual(actual["operation_step"], events["operation"]["step"])
                            if value in ("amber", "violet"):
                                reached.append(recorded["instance_id"])
                    self.assertEqual(summary["reached_instances"], reached)
                    self.assertEqual(bool(reached), expected == "FALSE")
                    if expected == "TRUE":
                        self.assertEqual(summary["blocked_instances"], ["row-1", "row-2"])
                        self.assertEqual(len(basis["evidence"]), 3)
                    if case == "incomplete":
                        self.assertEqual(len(records), 1)
                        self.assertIn("domain",basis["reason"])
                    if (api, case) == ("functions", "ordinary"):
                        self.check_mixed_observations(output / "mixed", cmd, profile)

    def check_mixed_observations(self, output, original_command, original_profile):
        store = output / "profiles"
        (store / "functions").mkdir(parents=True, exist_ok=True)
        index = json.loads((FIXTURE / "profiles/index.json").read_bytes())
        index["active"] = [entry for entry in index["active"] if entry["path"] == "functions/1.json"]
        write_json(store / "index.json", index)
        profile = deepcopy(original_profile)
        scenario, = profile["scenarios"]
        scenario["bindings"].append({"id": "runtime", "kind": "context", "description": "Selected run.",
                                     "selector": {"kind": "root_context", "name": "runtime"}})
        for event, operation in (("guard_event", "check"), ("card_event", "sink")):
            scenario["bindings"].append({"id": event, "kind": "event", "description": "Recorded target event.",
                                         "selector": {"kind": "event", "of": operation}})
        scenario["conditions"].append({"id": "guard_before_card", "kind": "sequence",
                                       "parameters": {"relation": "precedes", "context": "runtime",
                                                      "events": ["guard_event", "card_event"]},
                                       "support": deepcopy(scenario["conditions"][0]["support"])})
        scenario["logic"]["all"].append({"condition": "guard_before_card"})
        write_json(store / "functions/1.json", profile)
        trace = output / "broken.trace.json"
        trace.write_bytes(b'{"events":')
        path = output / "analysis.json"
        cmd = original_command.copy()
        cmd[cmd.index("--profiles") + 1] = str(store)
        cmd[cmd.index("--out") + 1] = str(path)
        cmd.extend(["--trace", str(trace)])
        proc = subprocess.run(cmd, cwd=ROOT, capture_output=True, timeout=300)
        if RECORD:
            write_json(output / "command.json", {"analyze": cmd, "exit_code": proc.returncode})
        self.assertEqual(proc.returncode, 2, proc.stderr)
        analysis = json.loads(path.read_bytes())["analysis"]
        self.assertEqual(analysis["technical_result"]["status"], "ERROR")
        finding, = analysis["findings"]
        self.assertEqual(finding["cve_result"]["verdict"], "UNKNOWN")
        scenario, = finding["scenarios"]
        rows = {row["condition_id"]: row for row in scenario["condition_results"]}
        self.assertEqual([rows[k]["value"] for k in ("present", "barrier", "guard_before_card")],
                         ["TRUE", "TRUE", "UNKNOWN"])
        self.assertEqual(rows["guard_before_card"]["effective_basis"]["path"], trace.as_posix())
        self.assertEqual(rows["barrier"]["basis"]["observations"][0]["sha256"],
                         digest(Path(cmd[cmd.index("--context") + 1])))

    def test_function_guard(self):
        self.check_api("functions")

    def test_method_guard(self):
        self.check_api("methods")

    def test_broken_suite_preserves_present(self):
        with tempfile.TemporaryDirectory() as tmp:
            output = RECORD or Path(tmp)
            output.mkdir(parents=True, exist_ok=True)
            context = output / "broken.context.json"
            context.write_bytes(b'{"run_id":')
            path = output / "broken.json"
            cmd = [sys.executable, "-m", "postsca", "analyze", "--sca-format", "cyclonedx-json",
                   "--sca", str(FIXTURE / "functions.cdx.json"), "--profiles", str(FIXTURE / "profiles"),
                   "--project", str(FIXTURE / "functions"), "--go", str(GO), "--context", str(context), "--out", str(path)]
            if CACHE:
                cmd.extend(["--cache", CACHE])
            proc = subprocess.run(cmd, cwd=ROOT, capture_output=True, timeout=300)
            if RECORD:
                write_json(output / "broken.commands.json", {"analyze": cmd, "exit_code": proc.returncode})
            self.assertEqual(proc.returncode, 2)
            analysis = json.loads(path.read_bytes())["analysis"]
            self.assertEqual(analysis["technical_result"]["status"], "ERROR")
            scenario, = analysis["findings"][0]["scenarios"]
            rows = {row["condition_id"]:row for row in scenario["condition_results"]}
            self.assertEqual(rows["present"]["value"], "TRUE")
            self.assertEqual(rows["barrier"]["value"], "UNKNOWN")
            self.assertEqual(rows["barrier"]["effective_basis"]["path"], context.as_posix())


if __name__ == "__main__":
    parser = argparse.ArgumentParser(add_help=False)
    parser.add_argument("--record", type=Path)
    args, extra = parser.parse_known_args()
    RECORD = args.record.resolve() if args.record else None
    unittest.main(argv=[sys.argv[0], *extra])
