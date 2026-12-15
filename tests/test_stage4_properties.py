"""Catalog properties of two profile-selected local APIs on an unchanged build."""
import argparse
import json
from pathlib import Path
import shutil
import tempfile
import unittest

from tests.stage4_cli import Stage4CLI, inputs, write_json
from tests.test_operation_contract import GO, ROOT


FIXTURE = ROOT / "tests/fixtures/stage4-values"
APP = FIXTURE / "app"
TARGETS = {"alpha": "Accept", "beta": "Store"}
RECORD = None
EXPECTED = {
    "present": "TRUE",
    "flag_eq": "TRUE", "flag_ne": "FALSE", "flag_in": "TRUE",
    "limit_eq": "TRUE", "limit_ne": "TRUE", "limit_in": "FALSE", "limit_lt": "FALSE",
    "limit_le": "TRUE", "limit_gt_operand": "TRUE", "limit_ge": "TRUE",
    "text_eq": "TRUE", "text_ne": "FALSE", "text_in": "TRUE", "is_array": "TRUE", "invalid_json": "FALSE",
    "string_bytes": "TRUE", "slice_count": "TRUE", "map_count": "TRUE", "count_lt": "TRUE",
    "count_le": "TRUE", "count_gt": "FALSE", "count_ge": "TRUE",
    "set_eq": "TRUE", "set_ne": "FALSE", "set_all": "TRUE", "set_any": "FALSE",
    "literal_key": "TRUE", "bound_key": "TRUE", "by_index": "TRUE", "runtime_value": "UNKNOWN",
    "runtime_class": "UNKNOWN",
}


@unittest.skipUnless(GO, "Stage 4 properties require the real typed Go snapshot")
class PropertyTests(Stage4CLI, unittest.TestCase):
    def test_catalog_operators_and_profile_selected_keys(self):
        before = inputs(APP)
        with tempfile.TemporaryDirectory() as tmp:
            output = RECORD or Path(tmp)
            kwargs = dict(fixture=FIXTURE, app=APP, output=output, record=RECORD, targets=TARGETS,
                          handler="data_property.local_value")
            self.run_cli(**kwargs, store=FIXTURE / "profiles", label="properties",
                         expected=dict.fromkeys(TARGETS, EXPECTED))
            store = output / "switch-key-profiles"
            shutil.copytree(FIXTURE / "profiles", store, dirs_exist_ok=True)
            profile_path = store / "values/1.json"
            profile = json.loads(profile_path.read_bytes())
            for scenario in profile["scenarios"]:
                literal, = [b for b in scenario["bindings"] if b["id"] == "entry_literal"]
                self.assertEqual(literal["selector"]["key"], {"literal": "key"})
                literal["selector"]["key"] = {"binding": "key"}
            write_json(profile_path, profile)
            self.run_cli(**kwargs, store=store, label="switch-key",
                         expected=dict.fromkeys(TARGETS, {**EXPECTED, "literal_key": "FALSE"}))
        self.assertEqual(before, inputs(APP))


if __name__ == "__main__":
    parser = argparse.ArgumentParser(add_help=False)
    parser.add_argument("--record", type=Path)
    options, rest = parser.parse_known_args()
    if options.record:
        RECORD = options.record.resolve()
        RECORD.mkdir(parents=True, exist_ok=True)
    unittest.main(argv=[__file__, *rest])
