"""Observe a file edit between v2 requests to a real stdio helper."""
import argparse
import hashlib
import json
from pathlib import Path
import shutil
import tempfile
import unittest
from unittest.mock import patch

from postsca.analysis_protocol import ProtocolError
from postsca.go_runner import GoRunner
from postsca.wire_protocol import condition_request
from tests.test_operation_contract import GO, PROJECT, ROOT


PROFILE = ROOT / "tests/fixtures/snapshot-planner/profiles/presence/1.json"
RECORD = None


def request_for(session, name, request_id):
    profile = json.loads(PROFILE.read_bytes())
    return condition_request(profile, profile["scenarios"][0]["id"], name,
                             snapshot_id=session.snapshot_id, request_id=request_id,
                             project_ref=session.project_ref)


@unittest.skipUnless(GO, "Go is required for the snapshot transport control")
class SnapshotSessionTests(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory(prefix="snapshot-session-")
        self.addCleanup(directory.cleanup)
        self.project = Path(directory.name) / "control"
        shutil.copytree(PROJECT, self.project)
        self.runner = GoRunner(self.project, go=GO, cache=ROOT / ".postsca-cache")
        self.runner.build_helper()

    def test_second_call_appears_only_in_the_next_session(self):
        source = self.project / "main.go"
        before = source.read_bytes()
        newline = b"\r\n" if b"\r\n" in before else b"\n"
        first_call = b"\tFirst()" + newline
        self.assertEqual(before.count(first_call), 1)
        after = before.replace(first_call, first_call + b"\tSecond()" + newline)
        original_hash, edited_hash = (hashlib.sha256(data).hexdigest() for data in (before, after))
        with self.runner.open_session() as original:
            first = original.check_request(request_for(original, "first_present", "before-edit"))
            self.assertEqual(first["status"], "TRUE", first)
            source.write_bytes(after)
            second = original.check_request(request_for(original, "second_present", "after-edit"))
            self.assertEqual(second["status"], "FALSE", second)
            for result in (first, second):
                self.assertEqual(result["snapshot_id"], original.snapshot_id)
                proof, = result["basis"]["evidence"]
                self.assertEqual(Path(proof["file"]), source)
                self.assertEqual(proof["sha256"], original_hash)
            self.assertEqual(first["request_id"], "before-edit")
            self.assertEqual(second["request_id"], "after-edit")
        with self.runner.open_session() as reopened:
            fresh = reopened.check_request(request_for(reopened, "second_present", "new-snapshot"))
            self.assertEqual(fresh["status"], "TRUE", fresh)
            self.assertNotEqual(original.snapshot_id, reopened.snapshot_id)
            self.assertEqual(fresh["snapshot_id"], reopened.snapshot_id)
            proof, = fresh["basis"]["evidence"]
            self.assertEqual(Path(proof["file"]), source)
            self.assertEqual(proof["sha256"], edited_hash)
            line = after.splitlines()[proof["line"] - 1]
            self.assertEqual(line.strip(), b"Second()")
            self.assertEqual(line[proof["column"] - 1:][:1], b"(")
        for session, expected_ids in ((original, ["before-edit", "after-edit"]),
                                      (reopened, ["new-snapshot"])):
            self.assertEqual(session.process.returncode, 0)
            events = session.record["events"]
            loads = [event for event in events if event["event"] == "project_load"]
            self.assertEqual(len(loads), 1, events)
            self.assertEqual(loads[0]["snapshot_id"], session.snapshot_id)
            self.assertEqual([e["request_id"] for e in events if e["event"] == "check"], expected_ids)
        if RECORD:
            for name, data in (("before-main.go", before), ("after-main.go", after)):
                (RECORD / name).write_bytes(data)
            observation = {"source_sha256": {"before": original_hash, "after": edited_hash},
                           "responses": [first, second, fresh], "commands": self.runner.commands}
            (RECORD / "mutation.json").write_text(
                json.dumps(observation, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")

    def test_stale_request_and_mismatched_responses_close_helper(self):
        for field in ("request.snapshot_id", "response.request_id", "response.snapshot_id"):
            with self.subTest(field=field), self.assertRaisesRegex(ProtocolError, field.split(".")[1]):
                with self.runner.open_session() as session:
                    request = request_for(session, "first_present", "correlation-control")
                    if field == "request.snapshot_id":
                        request["snapshot_id"] = "previous-session"
                        session.check_request(request)
                    else:
                        exchange = session._exchange

                        def corrupt(message):
                            response = exchange(message)
                            response[field.split(".")[1]] = "foreign"
                            return response

                        with patch.object(session, "_exchange", side_effect=corrupt):
                            session.check_request(request)
            self.assertIsNotNone(session.process.returncode)
            self.assertTrue(session.process.stdin.closed)
            self.assertTrue(session.process.stdout.closed)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(add_help=False)
    parser.add_argument("--record", type=Path)
    args, other = parser.parse_known_args()
    if args.record:
        RECORD = args.record.resolve()
        RECORD.mkdir(parents=True, exist_ok=True)
    unittest.main(argv=[__file__, *other])
