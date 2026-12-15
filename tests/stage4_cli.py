"""Assertions shared by the stage 4 real-CLI controls."""
import hashlib
import json
from pathlib import Path
import subprocess
import sys

from postsca.wire_protocol import project_condition, validate_response
from tests.test_operation_contract import GO, ROOT


def write_json(path, data):
    path.write_text(json.dumps(data, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")


def inputs(app):
    return {p: p.read_bytes() for p in app.rglob("*") if p.is_file()}


class Stage4CLI:
    def run_cli(self, *, fixture, store, app, label, output, record, expected, targets, handler, tags=None,
                verdict="UNKNOWN"):
        source = inputs(app)
        out = output / (label + ".json")
        argv = [sys.executable, "-m", "postsca", "analyze", "--sca-format", "cyclonedx-json",
                "--sca", str(fixture / "input.cdx.json"), "--profiles", str(store), "--project", str(app),
                "--package", ".", "--go", str(GO), "--out", str(out)]
        if tags:
            argv += ["--tags", tags]
        proc = subprocess.run(argv, cwd=ROOT, capture_output=True, timeout=300)
        if record:
            write_json(output / (label + "-command.json"), {"argv": argv, "exit_code": proc.returncode})
        self.assertEqual(proc.returncode, 0, out.read_text(encoding="utf-8") if out.exists() else proc.stderr)
        a = json.loads(out.read_bytes())["analysis"]
        self.assertEqual(a["technical_result"]["status"], "COMPLETE", a["technical_result"])
        self.assertEqual(inputs(app), source, "CLI changed the control project")
        finding, = a["findings"]
        selected = finding["profile"]
        self.assertEqual(selected["status"], "selected", selected)
        raw = Path(selected["path"]).read_bytes()
        self.assertEqual(hashlib.sha256(raw).hexdigest(), selected["sha256"])
        profile = json.loads(raw)
        self.assertEqual(selected["profile_id"], profile["profile_id"])
        self.assertEqual(finding["cve_result"]["verdict"], verdict)
        session, = [c for c in a["commands"] if "--session" in c["command"]]
        self.assertEqual(session["exit_code"], 0)
        loads = [e for e in session["events"] if e["event"] == "project_load"]
        self.assertEqual(len(loads), 1)
        self.assertEqual((loads[0]["project_loads"], loads[0]["snapshot_id"]), (1, a["snapshot_id"]))
        checks = [e for e in session["events"] if e["event"] == "check"]
        replies = {e["request_id"]: e for e in checks}
        self.assertEqual(len(replies), len(checks))
        seen, summary = set(), []
        self.assertEqual({s["scenario_id"] for s in finding["scenarios"]}, set(targets))
        for si, scenario in enumerate(finding["scenarios"]):
            group = scenario["scenario_id"]
            self.assertFalse(scenario["search_complete"])
            facts = {r["condition_id"]: r for r in scenario["condition_results"]}
            self.assertEqual(set(facts), set(expected[group]))
            for ci, row in enumerate(scenario["condition_results"]):
                cid, rid = row["condition_id"], row["request_id"]
                with self.subTest(label=label, api=group, condition=cid):
                    self.assertNotIn(rid, seen)
                    seen.add(rid)
                    event = replies.pop(rid)
                    self.assertEqual(row["profile_pointer"], f"/scenarios/{si}/conditions/{ci}")
                    self.assertEqual((row["snapshot_id"], event["snapshot_id"]), (a["snapshot_id"],) * 2)
                    req = project_condition(profile, group, cid, project_ref=loads[0]["project_ref"],
                                            request_id=rid, snapshot_id=a["snapshot_id"])
                    if cid == "present":
                        self.assertEqual(row["selected_handler"], "operation.present")
                    else:
                        selected_handler = handler[req["condition"]["kind"]] if isinstance(handler, dict) else handler
                        self.assertEqual(row["selected_handler"], selected_handler)
                        self.assertEqual(row["request"], req)
                        self.assertEqual(req["condition"]["parameters"]["at"], "target")
                    self.assertEqual(next(b["selector"]["names"] for b in req["bindings"] if b["id"] == "target"),
                                     [targets[group]])
                    native = row.get("analyzer_response", row)
                    response = {k: native[k] for k in ("protocol_version", "request_id", "snapshot_id", "status", "basis")}
                    validate_response(response, req)
                    value = expected[group][cid]
                    self.assertEqual(event["status"], response["status"])
                    self.assertEqual((row["status"], row["value"]), (value,) * 2, row["basis"])
                    self.assertEqual(row["completion"], "completed")
                    self.assertTrue(row["basis"]["reason"].strip())
                    evidence = row["basis"]["evidence"]
                    for point in evidence:
                        data = source[Path(point["file"])]
                        self.assertEqual(hashlib.sha256(data).hexdigest(), point["sha256"])
                        lines = data.splitlines()
                        self.assertIn(point["line"], range(1, len(lines) + 1))
                        self.assertIn(point["column"], range(1, len(lines[point["line"] - 1]) + 2))
                    if response["status"] != "UNKNOWN":
                        self.assertTrue(evidence)
                        site = evidence[0]
                        text = source[Path(site["file"])].splitlines()[site["line"] - 1]
                        self.assertEqual(text[site["column"] - 1:site["column"]], b"(")
                        self.assertTrue(text[:site["column"] - 1].endswith(targets[group].split(".")[-1].encode()))
                        witnesses = [c for c in scenario["candidates"] if c["facts"].get(cid, {}).get("request_id") == rid]
                        self.assertTrue(witnesses, (group, cid, row))
                        for candidate in witnesses:
                            self.assertEqual(candidate["snapshot_id"], a["snapshot_id"])
                            self.assertEqual(candidate["facts"][cid]["value"], value)
                            self.assertEqual([site[k] for k in ("file", "line", "column", "sha256")],
                                             [candidate["call"][k] for k in ("file", "line", "column", "sha256")])
                    summary.append({"api": group, "condition": cid, "expected": value, "actual": row["value"],
                                    "basis": row["basis"]["code"], "evidence_count": len(evidence),
                                    "request_id": rid, "snapshot_id": a["snapshot_id"]})
        self.assertEqual(replies, {})
        if record:
            write_json(output / (label + "-checked.json"), summary)
        return finding
