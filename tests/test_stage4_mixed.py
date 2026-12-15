"""Join a literal argument and a setting only at their verified call site."""
import argparse
import json
from pathlib import Path
import shutil
import tempfile
import unittest

from tests.stage4_cli import Stage4CLI, write_json
from tests.test_operation_contract import GO, ROOT


FIXTURE = ROOT / "tests/fixtures/stage4-config"
RECORD = None


@unittest.skipUnless(GO, "The mixed control needs the typed Go session")
class MixedTests(Stage4CLI, unittest.TestCase):
    def test_argument_and_receiver_share_only_their_own_call(self):
        with tempfile.TemporaryDirectory() as tmp:
            output = RECORD or Path(tmp)
            store = output / "mixed-profiles"
            shutil.copytree(FIXTURE / "profiles", store, dirs_exist_ok=True)
            path = store / "config/1.json"
            profile = json.loads(path.read_bytes())
            for s in profile["scenarios"]:
                cond = {c["id"]: c for c in s["conditions"]}
                selected = cond["backup_on" if s["id"] == "panel" else "enabled"]
                key = {"id": "key_matches", "kind": "data_property", "support": cond["present"]["support"],
                       "parameters": {"at": "target", "subject": "key", "feature": "value.string",
                                      "operator": "eq", "interpretation": "actual", "expected": {"literal": "active"}}}
                s["conditions"] = [cond["present"], key, selected]
                s["logic"] = {"all": [{"condition": c["id"]} for c in s["conditions"]]}
            write_json(path, profile)
            f = self.run_cli(fixture=FIXTURE, store=store, app=FIXTURE/"app", label="mixed",
                             output=output, record=RECORD, targets={"panel": "(*Panel).Show", "journal": "(*Log).Commit"},
                             handler={"data_property":"data_property.local_value", "configuration":"configuration.object_state"},
                             tags="zero", expected={
                                 "panel": {"present":"TRUE", "key_matches":"TRUE", "backup_on":"TRUE"},
                                 "journal": {"present":"TRUE", "key_matches":"TRUE", "enabled":"FALSE"}})
            points = set()
            for s in f["scenarios"]:
                candidate, = s["candidates"]
                present, arg, setting = s["condition_results"]
                identity = lambda r: tuple(r["basis"]["evidence"][0][k] for k in ("file","line","column","sha256"))
                self.assertEqual(identity(arg), identity(present))
                self.assertEqual(identity(setting), identity(arg))
                points.add(identity(setting))
                for r in (arg, setting):
                    self.assertEqual(r["inspected_scope"], {
                        "snapshot_id":candidate["snapshot_id"], "operation_binding":"target",
                        "subject_binding":r["request"]["condition"]["parameters"]["subject"],
                        "call_pointer":"/basis/evidence/0"})
                self.assertEqual(candidate["joint_feasibility"], "UNKNOWN")
                self.assertEqual(s["verdict"], "UNKNOWN")
                if s["scenario_id"] == "panel":
                    self.assertEqual((candidate["logic"],candidate["verdict"]), ("TRUE","UNKNOWN"))
                else:
                    self.assertEqual((candidate["logic"],candidate["verdict"]), ("FALSE","EXCLUDED"))
            self.assertEqual(len(points), 2)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(add_help=False)
    parser.add_argument("--record", type=Path)
    options, rest = parser.parse_known_args()
    if options.record:
        RECORD = options.record.resolve()
        RECORD.mkdir(parents=True, exist_ok=True)
    unittest.main(argv=[__file__, *rest])
