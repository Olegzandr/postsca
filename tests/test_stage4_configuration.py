"""Real CLI controls for the state of a typed receiver at a single use."""
import argparse
import json
from pathlib import Path
import shutil
import tempfile
import unittest

from tests.stage4_cli import Stage4CLI, inputs, write_json
from tests.test_operation_contract import GO, ROOT


FIXTURE = ROOT / "tests/fixtures/stage4-config"
APP = FIXTURE / "app"
TARGETS = {"panel": "(*Panel).Show", "journal": "(*Log).Commit"}
RECORD = None
# Enabled of panel, Enabled of journal, and Options["active"] of both.
MODES = {
    "configured": ("TRUE", "TRUE", "TRUE"),
    "zero": ("FALSE", "FALSE", "FALSE"),
    "alias": ("TRUE", "TRUE", "TRUE"),
    "distinct": ("FALSE", "FALSE", "FALSE"),
    "copy": ("FALSE", "FALSE", "FALSE"),
    "late": ("FALSE", "FALSE", "FALSE"),
    "branches": ("FALSE", "FALSE", "FALSE"),
    "unknown": ("UNKNOWN", "UNKNOWN", "FALSE"),
    "independent": ("UNKNOWN", "TRUE", "FALSE"),
}


@unittest.skipUnless(GO, "Configuration controls require a real typed Go snapshot")
class ConfigurationTests(Stage4CLI, unittest.TestCase):
    def check_build(self, mode, output, store, *, switch=False):
        panel, journal, active = MODES[mode]
        expected = {api: {"present": "TRUE", "enabled": "TRUE" if switch or ready == "TRUE" else "FALSE", "backup_on": "TRUE",
                          "literal_option_ok": "TRUE", "option_large": active}
                    for api, ready in (("panel", panel), ("journal", journal))}
        finding = self.run_cli(fixture=FIXTURE, store=store, app=APP, label="switch-field" if switch else mode,
                               output=output, record=RECORD, targets=TARGETS, handler="configuration.object_state",
                               tags=None if mode == "configured" else mode, expected=expected,
                               verdict="EXCLUDED" if mode == "unknown" else "UNKNOWN")
        for scenario in finding["scenarios"]:
            api = scenario["scenario_id"]
            by_id = {row["condition_id"]: row for row in scenario["condition_results"]}
            row = by_id["enabled"]
            bindings = {b["id"]: b["selector"] for b in row["request"]["bindings"]}
            self.assertEqual(bindings["policy"], {"kind": "receiver", "of": "target"})
            field = "Backup" if switch else "Enabled"
            self.assertEqual(bindings["selected"], {"kind": "member", "of": "policy", "path": [field]})
            opts = {b["id"]: b["selector"] for b in by_id["option_large"]["request"]["bindings"]}
            self.assertEqual(opts["bound_option"], {"kind": "element", "of": "settings", "key": {"binding": "key"}})
            self.assertEqual(opts["key"], {"kind": "argument", "of": "target", "index": 0})
            unresolved = not switch and (panel if api == "panel" else journal) == "UNKNOWN"
            wanted = "repository_setting_unresolved" if unresolved else "configuration_state_known"
            self.assertEqual(row["basis"]["code"], wanted)
            evidence = row["basis"]["evidence"]
            self.assertTrue(evidence)
            proof_lines = [Path(point["file"]).read_text(encoding="utf-8").splitlines()[point["line"] - 1].strip()
                           for point in evidence]
            if mode in ("configured", "alias"):
                self.assertTrue(any(".SetReady(true)" in line for line in proof_lines), proof_lines)
                self.assertTrue(any(".Enabled = v" in line for line in proof_lines), proof_lines)
            if mode == "alias":
                assignment = "pp := p" if api == "panel" else "jj := j"
                self.assertIn(assignment, proof_lines)
            if mode == "late" and not switch:
                self.assertFalse(any(".SetReady(true)" in line for line in proof_lines), proof_lines)
            if unresolved:
                self.assertEqual(row["analyzer_response"]["status"], "UNKNOWN")
                self.assertEqual(row["basis"]["reason"], "Значение не определено по коду")
                self.assertEqual(scenario["invariant_evaluation"]["facts"]["enabled"]["value"], "FALSE")
                self.assertTrue(any("indirect(&" in line for line in proof_lines), proof_lines)
            if mode == "branches":
                self.assertTrue(any('os.Getenv("SHOW_OPTIONS")' in line for line in proof_lines), proof_lines)

    def test_receiver_states_at_both_typed_method_calls(self):
        before = inputs(APP)
        with tempfile.TemporaryDirectory() as tmp:
            for mode in MODES:
                with self.subTest(mode=mode):
                    self.check_build(mode, RECORD or Path(tmp), FIXTURE / "profiles")
        self.assertEqual(inputs(APP), before)

    def test_switch_selected_field_without_rebuilding_the_source(self):
        before = inputs(APP)
        with tempfile.TemporaryDirectory() as tmp:
            output = RECORD or Path(tmp)
            store = output / "switch-field-profiles"
            shutil.copytree(FIXTURE / "profiles", store, dirs_exist_ok=True)
            path = store / "config/1.json"
            profile = json.loads(path.read_bytes())
            for scenario in profile["scenarios"]:
                selected, = [b for b in scenario["bindings"] if b["id"] == "selected"]
                self.assertEqual(selected["selector"]["path"], ["Enabled"])
                selected["selector"]["path"] = ["Backup"]
            write_json(path, profile)
            self.check_build("zero", output, store, switch=True)
        self.assertEqual(inputs(APP), before)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(add_help=False)
    parser.add_argument("--record", type=Path)
    options, rest = parser.parse_known_args()
    if options.record:
        RECORD = options.record.resolve()
        RECORD.mkdir(parents=True, exist_ok=True)
    unittest.main(argv=[__file__, *rest])
