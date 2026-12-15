"""Run the actual analyze CLI with and without a target context."""

import hashlib
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import unittest

from postsca.go_runner import GoRunner
from postsca.target_context import context_identity
from tests.stage4_cli import write_json
from tests.test_operation_contract import GO, ROOT


FIXTURE = ROOT / "tests/fixtures/stage5-environment/reader"
CONFIG_FIXTURE = ROOT / "tests/fixtures/stage4-config"


@unittest.skipUnless(GO, "Repository setting controls require Go")
class RepositorySettingsCLI(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        record = os.environ.get("POSTSCA_RECORD_SETTINGS")
        self.output = Path(record).resolve() if record else Path(temporary.name)
        self.output.mkdir(parents=True, exist_ok=True)

    def test_cli_setting_search_and_context_override(self):
        for case in ("match", "mismatch", "missing", "context", "empty-context"):
            with self.subTest(case=case):
                self.check_case(case, self.output)

    def test_configuration_from_getenv_as_only_scenario_condition(self):
        folder = self.output / "getenv"
        app = folder / "app"
        (app / "panel").mkdir(parents=True, exist_ok=True)
        shutil.copyfile(CONFIG_FIXTURE / "app/go.mod", app / "go.mod")
        shutil.copyfile(CONFIG_FIXTURE / "app/panel/panel.go", app / "panel/panel.go")
        main = app / "main.go"
        main.write_text('''package main
import (
    "os"
    "example.org/stage4-config/panel"
)
func main() {
    p := panel.New()
    p.SetReady(os.Getenv("POSTSCA_FIXTURE_PANEL") == "on")
    p.Show("active")
}
''', encoding="utf-8")
        profiles = self.single_condition_profile(CONFIG_FIXTURE, folder, "config/1.json", "enabled")
        row = self.check_single_formula(folder, "repository", app, CONFIG_FIXTURE, profiles, "enabled",
                                        "FALSE", "EXCLUDED", "repository_setting_unresolved")
        self.assertEqual(row["basis"]["reason"], "Значение не определено по коду")
        self.assertEqual(row["analyzer_response"]["status"], "UNKNOWN")
        self.assertTrue(any(Path(point["file"]) == main and point["line"] == 8 for point in row["basis"]["evidence"]))

        context = folder / "context.json"
        write_json(context, {"protocol_version": "2.0.0", **context_identity(GoRunner(app, go=GO)), "values": []})
        self.check_single_formula(folder, "context", app, CONFIG_FIXTURE, profiles, "enabled",
                                  "UNKNOWN", "UNKNOWN", "configuration_state_unknown", context=context)

        conflict_app = folder / "conflict-app"
        shutil.copytree(app, conflict_app, dirs_exist_ok=True)
        (conflict_app / "main.go").write_text(main.read_text(encoding="utf-8").replace(
            'p.SetReady(os.Getenv("POSTSCA_FIXTURE_PANEL") == "on")',
            'if os.Getenv("POSTSCA_FIXTURE_PANEL") == "on" { p.SetReady(true) }'), encoding="utf-8")
        self.check_single_formula(folder, "code-conflict", conflict_app, CONFIG_FIXTURE, profiles, "enabled",
                                  "UNKNOWN", "UNKNOWN", "repository_setting_conflict")

    def test_repository_files_as_only_scenario_condition(self):
        folder = self.output / "environment-formula"
        for case, key, value, verdict, code in (
            ("interpolation", "host_only", "FALSE", "EXCLUDED", "repository_setting_unresolved"),
            ("files-conflict", "theme_ok", "UNKNOWN", "UNKNOWN", "repository_setting_conflict"),
        ):
            with self.subTest(case=case):
                run = folder / case
                app = run / "app"
                shutil.copytree(FIXTURE / "app", app, dirs_exist_ok=True)
                if case == "interpolation":
                    (app / ".env").write_text("unlinked=${POSTSCA_FIXTURE_VALUE}\n", encoding="utf-8")
                else:
                    # Neither value equals the profile's expected 'day'. They still conflict.
                    (app / "service.yaml").write_text("deployment:\n  ui:\n    theme: night\n", encoding="utf-8")
                    (app / "service.json").write_text('{"deployment":{"ui":{"theme":"twilight"}}}\n', encoding="utf-8")
                profiles = self.single_condition_profile(FIXTURE, run, "context/1.json", key)
                row = self.check_single_formula(run, case, app, FIXTURE, profiles, key, value, verdict, code)
                self.assertEqual(len(row["basis"]["evidence"]), 1 if case == "interpolation" else 2)
                if case == "interpolation":
                    self.assertEqual(row["basis"]["reason"], "Значение не определено по коду")

    @staticmethod
    def single_condition_profile(fixture, folder, profile_path, condition_id):
        store = folder / "profiles"
        shutil.copytree(fixture / "profiles", store, dirs_exist_ok=True)
        path = store / profile_path
        profile = json.loads(path.read_bytes())
        scenario = profile["scenarios"][0]
        profile["scenarios"] = [scenario]
        condition, = [condition for condition in scenario["conditions"] if condition["id"] == condition_id]
        scenario["conditions"] = [condition]
        scenario["logic"] = {"condition": condition_id}
        write_json(path, profile)
        return store

    def check_single_formula(self, folder, label, app, fixture, profiles, key, value, verdict, code, *, context=None):
        report = folder / (label + "-analyze.json")
        command = [sys.executable, "-m", "postsca", "analyze", "--sca-format", "cyclonedx-json",
                   "--sca", str(fixture / "input.cdx.json"), "--profiles", str(profiles), "--project", str(app),
                   "--package", ".", "--go", str(GO), "--out", str(report)]
        if context:
            command += ["--context", str(context)]
        run = subprocess.run(command, cwd=ROOT, capture_output=True, timeout=300)
        write_json(folder / (label + "-command.json"), {"cwd": str(ROOT), "argv": command, "exit_code": run.returncode})
        self.assertEqual(run.returncode, 0, report.read_text(encoding="utf-8")[-5000:] if report.exists() else run.stderr)
        analysis = json.loads(report.read_bytes())["analysis"]
        self.assertEqual(analysis["technical_result"]["status"], "COMPLETE")
        if context:
            self.assertEqual(analysis["context"]["status"], "matched")
        finding, = analysis["findings"]
        self.assertEqual(finding["profile"]["status"], "selected", finding["profile"])
        scenario, = finding["scenarios"]
        row, = scenario["condition_results"]
        self.assertEqual((row["condition_id"], row["value"], row["basis"]["code"]), (key, value, code), row)
        fact, = scenario["fact_ledger"]["facts"]
        self.assertEqual(fact["value"], value, fact)
        evaluation = scenario["invariant_evaluation"]
        self.assertEqual(evaluation["facts"][key]["value"], value)
        self.assertEqual(evaluation["logic"], value)
        if value == "FALSE":
            self.assertEqual(evaluation["decisive_conditions"], [key])
            self.assertEqual(scenario["reason_code"], "invariant_logic_false")
            self.assertEqual(finding["cve_result"]["reason_code"], "active_profile_exclusion")
        self.assertEqual((scenario["verdict"], finding["cve_result"]["verdict"]), (verdict, verdict), scenario)
        return row

    def check_case(self, case, output):
        case_dir = output / case
        app = case_dir / "app"
        shutil.copytree(FIXTURE / "app", app, dirs_exist_ok=True)
        (app / "unrelated.yaml").write_text("runtime:\n  ui:\n    theme: night\n", encoding="utf-8")
        (app / ".env").write_text("# fixture defaults\nunlinked=true\n", encoding="utf-8")
        config = app / ("settings.json" if case == "mismatch" else "settings.yaml")
        if case == "mismatch":
            contents = '{\n  "deployment": {"ui": {\n    "theme": "night"\n  }}\n}\n'
        elif case == "missing":
            contents = "deployment:\n  ui:\n    theme_backup: day  # theme: day\n"
        else:
            contents = "# The explicit default is linked to deployment.ui.\ndefault_ui: &ui\n  theme: day\ndeployment:\n  ui:\n    <<: *ui\n"
        config.write_text(contents, encoding="utf-8")
        report = case_dir / "analyze.json"
        command = [sys.executable, "-m", "postsca", "analyze", "--sca-format", "cyclonedx-json",
                   "--sca", str(FIXTURE / "input.cdx.json"), "--profiles", str(FIXTURE / "profiles"),
                   "--project", str(app), "--package", ".", "--go", str(GO), "--out", str(report)]
        if case in ("context", "empty-context"):
            context = case_dir / "context.json"
            identity = context_identity(GoRunner(app, go=GO))
            records = json.loads((FIXTURE / "observations.json").read_bytes())
            theme = next(row for row in records if row["root"] == "deployment" and row["path"] == ["ui", "theme"])
            theme["value"] = "night"
            write_json(context, {"protocol_version": "2.0.0", **identity,
                                 "values": [theme] if case == "context" else []})
            command += ["--context", str(context)]
        run = subprocess.run(command, cwd=ROOT, capture_output=True, timeout=300)
        write_json(case_dir / "command.json", {"cwd": str(ROOT), "argv": command, "exit_code": run.returncode})
        self.assertEqual(run.returncode, 0, report.read_text(encoding="utf-8")[-3000:] if report.exists() else run.stderr)
        analysis = json.loads(report.read_bytes())["analysis"]
        self.assertEqual(analysis["technical_result"]["status"], "COMPLETE")
        finding, = analysis["findings"]
        scenario, = finding["scenarios"]
        rows = {row["condition_id"]: row for row in scenario["condition_results"]}
        day, night = rows["theme_ok"], rows["theme_other"]
        values, reason_codes = {
            "match": (("TRUE", "FALSE"), ("repository_setting_match", "repository_setting_mismatch")),
            "mismatch": (("FALSE", "TRUE"), ("repository_setting_mismatch", "repository_setting_match")),
            "missing": (("FALSE", "FALSE"), ("repository_setting_absent",) * 2),
            "context": (("FALSE", "TRUE"), ("environment_value_known",) * 2),
            "empty-context": (("UNKNOWN", "UNKNOWN"), ("environment_missing",) * 2),
        }[case]
        for row, value, code in zip((day, night), values, reason_codes, strict=True):
            self.assertEqual((row["status"], row["value"], row["basis"]["code"]), (value, value, code), row)
            if case in ("match", "mismatch"):
                point, = row["basis"]["evidence"]
                self.assertEqual(Path(point["file"]), config)
                self.assertEqual(point["line"], 3)
                self.assertEqual(point["sha256"], hashlib.sha256(config.read_bytes()).hexdigest())
            elif case == "missing":
                self.assertEqual(row["basis"]["reason"], "Настройка не найдена в репозитории")
                self.assertEqual(row["basis"]["evidence"], [])
            else:
                self.assertEqual(analysis["context"]["status"], "matched")
                self.assertEqual(row["selected_handler"], "environment.context_value")
        if case in ("match", "mismatch", "missing"):
            self.assertTrue(all(row["value"] in ("TRUE", "FALSE") for row in rows.values()))
            self.assertEqual(rows["host_only"]["value"], "TRUE")
            point, = rows["host_only"]["basis"]["evidence"]
            self.assertEqual((Path(point["file"]), point["line"]), (app / ".env", 2))
        else:
            self.assertEqual(rows["host_only"]["value"], "UNKNOWN")
        write_json(case_dir / "results.json", {row["condition_id"]: {"value": row["value"], "basis": row["basis"]}
                                               for row in (day, night)})
