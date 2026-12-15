"""Native, scoped event instances compared by the sequence handler in postsca analyze."""
import argparse
from collections import Counter
import hashlib
import json
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import unittest

from postsca.wire_protocol import project_condition, validate_response
from scripts.record_sequence_demo import FIXTURE, record, recording_session, write_json
from tests.test_operation_contract import GO, ROOT


# Expected values for precedes, all_in_stream, selected(only the fourth operation).
# Fixed from the native programs before running the analyzer.
EXPECTED = {
    "forward": "TTT", "reverse": "FFF", "intermediate": "TFT",
    "partial": "TUU", "interval": "TTT", "outside-interval": "TUU",
    "different-objects": "UUU", "different-streams": "UUU", "unordered": "UUU",
    "first-only": "UUU", "last-only": "UUU", "repeat": "TTT",
}
RECORD = None
CACHE = ROOT / ".postsca-cache"


def sha(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


@unittest.skipUnless(GO, "The event-sequence controls require a native Go toolchain")
class SequenceControlTests(unittest.TestCase):
    def run_cli(self, api, store, trace, dest, expected):
        dest.mkdir(parents=True, exist_ok=True)
        path = dest / "analysis.json"
        argv = [sys.executable, "-m", "postsca", "analyze", "--sca-format", "cyclonedx-json",
                "--sca", str(FIXTURE / (api + ".cdx.json")), "--profiles", str(store),
                "--project", str(FIXTURE / api), "--go", str(GO), "--cache", str(CACHE),
                "--trace", str(trace), "--out", str(path)]
        run = subprocess.run(argv, cwd=ROOT, capture_output=True, timeout=240)
        write_json(dest / "analyze-command.json", {"argv": argv, "exit_code": run.returncode})
        self.assertEqual(run.returncode, 0, path.read_text(encoding="utf-8")[-4000:] if path.is_file() else run.stderr)
        analysis = json.loads(path.read_bytes())["analysis"]
        self.assertEqual(analysis["technical_result"]["status"], "COMPLETE")
        finding, = analysis["findings"]
        self.assertEqual(finding["profile"]["status"], "selected", finding["profile"])
        self.assertEqual(finding["cve_result"]["verdict"], "UNKNOWN")
        scenario, = finding["scenarios"]
        result = {r["condition_id"]: r for r in scenario["condition_results"]}
        self.assertEqual(result["present"]["value"], "TRUE")
        document = json.loads(trace.read_bytes())
        trace_sha = sha(trace)
        native_sha = document["provenance"]["locator"].removeprefix("sha256:")
        native_file = trace.with_name(native_sha + ".json")
        self.assertEqual(sha(native_file), native_sha)
        raw = json.loads(native_file.read_bytes())
        for field in ("target_id", "build_id", "run_id", "streams", "objects", "events", "coverage", "order"):
            self.assertEqual(document[field], raw[field])
        profile = json.loads((store / api / "1.json").read_bytes())
        self.assertEqual(len({r["request_id"] for r in result.values()}), 4)
        events = {e["id"]: e for e in raw["events"]}
        checked = {}
        for cid, code in zip(("before", "adjacent", "selected"), expected, strict=True):
            row = result[cid]
            self.assertEqual(row["value"], {"T": "TRUE", "F": "FALSE", "U": "UNKNOWN"}[code], row["basis"])
            request = row["request"]
            external = [{"kind": "trace", "sha256": trace_sha, "snapshot_id": analysis["snapshot_id"]}]
            self.assertEqual(request, project_condition(profile, "event_order", cid, project_ref=request["project_ref"],
                             request_id=row["request_id"], snapshot_id=analysis["snapshot_id"], external_refs=external))
            validate_response({k: row[k] for k in ("protocol_version", "request_id", "snapshot_id", "status", "basis")}, request)
            proof = row["basis"]["sequence"]
            self.assertEqual((proof["run_id"], proof["trace_sha256"], proof["raw_sha256"]),
                             (raw["run_id"], trace_sha, native_sha))
            self.assertTrue(row["basis"]["evidence"])
            for location in row["basis"]["evidence"]:
                source = FIXTURE / api / "main.go"
                self.assertEqual(Path(location["file"]), source)
                self.assertEqual(location["sha256"], sha(source))
                line = source.read_bytes().splitlines()[location["line"] - 1]
                symbol = location["function"].rsplit(".", 1)[-1]
                self.assertTrue(line[location["column"] - 1:].startswith(symbol.encode() + b"("), location)
            for pair in proof["pairs"]:
                for side in ("first", "second"):
                    event = events[pair[side]]
                    self.assertEqual((pair[side + "_objects"], pair[side + "_stream"]), (event["objects"], event["stream"]))
                    self.assertIn("/events/" + str(raw["events"].index(event)), pair["source_pointers"])
                for pointer in pair["source_pointers"]:
                    _, array, index = pointer.split("/")
                    self.assertEqual(raw[array][int(index)], document[array][int(index)])
                self.assertTrue(pair["reason"])
            checked[cid] = {"expected": row["value"], "actual": row["status"], "pairs": proof["pairs"]}
        write_json(dest / "checked.json", checked)
        return checked

    def check_api(self, api):
        with tempfile.TemporaryDirectory() as tmp, recording_session(api, GO, CACHE) as native:
            root = (RECORD or Path(tmp)) / api
            run_ids = set()
            documents = {mode: record(native, mode, root / mode) for mode in EXPECTED}
            for mode, expected in EXPECTED.items():
                with self.subTest(api=api, mode=mode):
                    folder = root / mode
                    doc = documents[mode]
                    self.assertNotIn(doc["run_id"], run_ids)
                    run_ids.add(doc["run_id"])
                    result = self.run_cli(api, FIXTURE / "profiles", folder / "trace.json", folder, expected)
                    pairs = result["before"]["pairs"]
                    if mode == "repeat":
                        self.assertEqual(Counter(p["status"] for p in pairs), {"TRUE": 3, "FALSE": 1})
                        self.assertEqual(len({(p["first"], p["second"]) for p in pairs}), 4)
                    if mode in ("first-only", "last-only"):
                        self.assertEqual(pairs, [])
                    if mode == "unordered":
                        self.assertEqual(doc["order"], [])
                    if mode == "different-streams":
                        # Even a proved temporal edge does not merge different application streams.
                        self.assertEqual(doc["order"], [{"before": "main-1", "after": "main-2"}])
                        self.assertEqual({e["stream"] for e in doc["events"]}, {"primary", "secondary"})
                        for check in result.values():
                            pair, = check["pairs"]
                            self.assertIn("different streams", pair["reason"])
            with self.subTest(api=api, mode="switch-profile"):
                # Replay the exact same bytes and binary, counting the intervening event instead.
                folder = root / "switch-profile"
                store = folder / "profiles"
                shutil.copytree(FIXTURE / "profiles", store, dirs_exist_ok=True)
                path = store / api / "1.json"
                profile = json.loads(path.read_bytes())
                selected = next(c for c in profile["scenarios"][0]["conditions"] if c["id"] == "selected")
                selected["parameters"]["stream"]["intermediate"]["events"] = ["extra"]
                write_json(path, profile)
                self.run_cli(api, store, root / "intermediate/trace.json", folder, "TFF")
            write_json(root / "build-commands.json", native[2].commands)

    def test_ledger_methods(self):
        self.check_api("ledger")

    def test_palette_functions(self):
        self.check_api("palette")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(add_help=False)
    parser.add_argument("--record", type=Path)
    parser.add_argument("--cache", type=Path)
    options, other = parser.parse_known_args()
    if options.record:
        RECORD = options.record.resolve()
    if options.cache:
        CACHE = options.cache.resolve()
    unittest.main(argv=[__file__, *other])
