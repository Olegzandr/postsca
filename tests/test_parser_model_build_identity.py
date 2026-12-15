"""Embedded model bytes are part of the helper's reported source identity."""
from pathlib import Path
import hashlib
import json
import tempfile
import unittest
from unittest.mock import patch

from postsca.go_runner import GoRunner


class ParserModelBuildIdentityTests(unittest.TestCase):
    def test_historical_profiles_catalogs_and_shape_contract_are_unchanged(self):
        project = Path(__file__).resolve().parents[1]
        manifest = json.loads((project / "tests/fixtures/yaml-parser-protected-resources.json").read_bytes())
        for row in manifest["files"]:
            with self.subTest(path=row["path"]):
                self.assertEqual(hashlib.sha256((project / row["path"]).read_bytes()).hexdigest(), row["sha256"])

    def test_changing_only_embedded_model_changes_binary_and_source_identity(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            helper = root / "helper"
            helper.mkdir()
            (helper / "main.go").write_text("package main\nfunc main() {}\n")
            (helper / "go.mod").write_text("module example.org/helper\ngo 1.26\n")
            model = helper / "model.json"
            model.write_bytes(b'{"model":"one"}\n')
            runner = GoRunner.__new__(GoRunner)
            runner.host, runner.cache, runner.go = {"GOVERSION": "go1.26.10"}, root / "cache", "go"
            builds = []
            runner.run = lambda command, cwd: builds.append(command)
            with patch("postsca.go_runner.HELPER", helper):
                first = runner.build_helper()
                first_binary = runner.binary
                model.write_bytes(b'{"model":"two"}\n')
                second = runner.build_helper()
            self.assertNotEqual(first["source_sha256"], second["source_sha256"])
            self.assertNotEqual(first_binary, runner.binary)
            self.assertEqual(len(builds), 2)


if __name__ == "__main__":
    unittest.main()
