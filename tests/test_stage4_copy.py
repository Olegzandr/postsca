"""Compare the modeled receiver with a real Go value captured at each API call."""
import argparse
import json
from pathlib import Path
import subprocess
import tempfile
import unittest

from tests.stage4_cli import Stage4CLI, write_json
from tests.test_stage4_configuration import FIXTURE, TARGETS
from tests.test_operation_contract import GO, ROOT


APP = ROOT / "tests/fixtures/stage4-copy/app"
RECORD = None
# Build tag, field, optional element key, expected value of the original receiver.
CASES = (
    ("alias", "Enabled", None, True),
    ("value_copy", "Enabled", None, False),
    ("new_value", "Enabled", None, False),
    ("new_deref", "Enabled", None, False),
    ("map_shared", "Flags", "active", True),
    ("array_copy", "Cells", 0, False),
    ("slice_shared", "Bits", 0, True),
    ("pointer_value", "Enabled", None, True),
    ("zero_type", "Enabled", None, False),
)


def profile_store(root, mode, field, key):
    store = root / (mode + "-profiles")
    (store / "config").mkdir(parents=True, exist_ok=True)
    original = FIXTURE / "profiles"
    (store / "index.json").write_bytes((original / "index.json").read_bytes())
    profile = json.loads((original / "config/1.json").read_bytes())
    profile["sources"][0]["title"] = "Native and typed receiver-copy controls"
    for scenario in profile["scenarios"]:
        bindings = {b["id"]: b for b in scenario["bindings"]}
        selected = bindings["selected"]
        selected["selector"]["path"] = [field]
        scenario["bindings"] = [bindings["target"], bindings["policy"], selected]
        if key is not None:
            element = bindings["literal_option"]
            element["selector"] = {"kind": "element", "of": "selected", "key": {"literal": key}}
            scenario["bindings"].append(element)
        present, setting = scenario["conditions"][:2]
        setting["id"] = "setting"
        setting["parameters"]["subject"] = "selected" if key is None else "literal_option"
        scenario["conditions"] = [present, setting]
        scenario["logic"] = {"all": [{"condition": c["id"]} for c in scenario["conditions"]]}
    def update_locators(node):
        if isinstance(node, dict):
            for k, value in node.items():
                if k == "locator":
                    node[k] = f"tests/fixtures/stage4-copy/app/main_{mode}.go"
                else:
                    update_locators(value)
        elif isinstance(node, list):
            for item in node:
                update_locators(item)
    update_locators(profile)
    write_json(store / "config/1.json", profile)
    return store


@unittest.skipUnless(GO, "The copy controls require Go 1.26 and a typed project snapshot")
class ReceiverCopyTests(Stage4CLI, unittest.TestCase):
    def test_value_at_the_original_receiver_matches_native_go(self):
        results = []
        with tempfile.TemporaryDirectory() as tmp:
            output = RECORD or Path(tmp)
            for mode, field, key, expected in CASES:
                with self.subTest(mode=mode):
                    argv = [str(GO), "run", "-tags", mode, "."]
                    native = subprocess.run(argv, cwd=APP, capture_output=True, timeout=180)
                    if RECORD:
                        (output / (mode + "-native.stdout")).write_bytes(native.stdout)
                        (output / (mode + "-native.stderr")).write_bytes(native.stderr)
                        write_json(output / (mode + "-native-command.json"),
                                   {"argv": argv, "cwd": str(APP), "exit_code": native.returncode})
                    self.assertEqual(native.returncode, 0, native.stderr)
                    values = dict(line.split() for line in native.stdout.decode().splitlines())
                    self.assertEqual(values, dict.fromkeys(TARGETS, str(expected).lower()))
                    store = profile_store(output, mode, field, key)
                    finding = self.run_cli(
                        fixture=FIXTURE, store=store, app=APP, label=mode, tags=mode, output=output,
                        record=RECORD, targets=TARGETS, handler="configuration.object_state",
                        expected={api: {"present": "TRUE", "setting": v.upper()} for api, v in values.items()},
                    )
                    for scenario in finding["scenarios"]:
                        present, setting = scenario["condition_results"]
                        self.assertEqual(setting["basis"]["code"], "configuration_state_known")
                        use = setting["basis"]["evidence"][0]
                        self.assertEqual(Path(use["file"]), APP / f"main_{mode}.go")
                        site = ("file", "line", "column", "sha256")
                        self.assertEqual([use[k] for k in site], [present["basis"]["evidence"][0][k] for k in site])
                        api = scenario["scenario_id"]
                        results.append({"case": mode, "api": api, "native": values[api].upper(),
                                        "analyze": setting["value"], "expected": str(expected).upper(),
                                        "call": {k: use[k] for k in site}, "request_id": setting["request_id"],
                                        "snapshot_id": setting["snapshot_id"]})
            if RECORD:
                write_json(output / "comparisons.json", results)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(add_help=False)
    parser.add_argument("--record", type=Path)
    args, other = parser.parse_known_args()
    if args.record is not None:
        RECORD = args.record.resolve()
        RECORD.mkdir(parents=True, exist_ok=True)
    unittest.main(argv=[__file__, *other])
