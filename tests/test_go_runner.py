import os
from pathlib import Path
import shutil
import subprocess
import tempfile
import unittest
from unittest import mock

from postsca import go_runner
from tests.test_analyze import GO, ROOT


class ModuleDirectoryTests(unittest.TestCase):
    def test_only_the_same_unmodified_module_can_fill_a_missing_directory(self):
        selected = {"Path": "example.org/m", "Version": "v1.0.0", "Sum": "h1:a", "GoMod": "m.mod"}
        loaded = dict(selected, Dir="module")
        for change in ({"Version": "v1.1.0"}, {"Sum": "h1:b"}, {"Dir": "other"},
                       {"Replace": {"Dir": "local"}}, {"GoMod": "other.mod"}):
            with self.subTest(change=change):
                runner = go_runner.GoRunner.__new__(go_runner.GoRunner)
                runner.binary = mock.sentinel.helper
                runner.modules = [selected.copy()]
                runner._list_modules = mock.Mock(return_value=[dict(loaded, **change)])
                runner.refresh_downloaded_modules([loaded])
                self.assertEqual(runner.modules, [selected])
                self.assertIs(runner.binary, mock.sentinel.helper)

    @unittest.skipUnless(GO, "Go is required to exercise a cold module cache")
    def test_cold_and_warm_module_directories_match(self):
        fixtures = ROOT / "tests/fixtures"
        project = fixtures / "joint-receiver/app"
        env = dict(GOPROXY=(fixtures / "go-proxy").as_uri(), GONOPROXY="none",
                   GONOSUMDB="example.org/*")
        with tempfile.TemporaryDirectory() as cache, mock.patch.dict(os.environ, env):
            runner = go_runner.GoRunner(project, go=GO, cache=cache)
            self.assertIsNone(runner.binary)
            runner.run([runner.go, "list", "-deps", "."], project, env=runner.target_env)
            warm = runner._list_modules()
            dependency, = [m for m in warm if not m.get("Main")]
            self.assertTrue(Path(dependency["Dir"]).is_dir())
            loaded = [{k: dependency[k] for k in ("Path", "Version", "Dir")}]
            runner.refresh_downloaded_modules(loaded)
            self.assertEqual(runner.modules, warm)
            with mock.patch.object(runner, "_list_modules") as again:
                runner.refresh_downloaded_modules(loaded)
                again.assert_not_called()


@unittest.skipUnless(GO, "Go >=1.26 is required for the VCS build regression")
class HelperBuildTests(unittest.TestCase):
    def test_helper_build_is_independent_of_invalid_parent_vcs_metadata(self):
        with tempfile.TemporaryDirectory(prefix=".analyze-test-vcs-", dir=ROOT) as directory:
            root = Path(directory).resolve()
            self.assertEqual(root.parent, ROOT)
            # A broken repository marker must not make source analysis depend
            # on whether Git can obtain its status/revision (or is installed).
            (root / ".git").mkdir()
            (root / ".git/HEAD").write_text("unreadable repository state\n", encoding="utf-8")
            helper = root / "helper"
            shutil.copytree(go_runner.HELPER, helper, ignore=shutil.ignore_patterns("__pycache__"))
            project = root / "target"
            project.mkdir()
            (project / "go.mod").write_text("module example.org/vcs-control\n\ngo 1.26.0\n", encoding="utf-8")
            runner = go_runner.GoRunner(project, go=GO, cache=ROOT / ".postsca-cache")
            baseline = subprocess.run([runner.go, "build", "-buildvcs=true", "-o", str(root / "baseline.exe"), "."],
                                      cwd=helper, env=runner.env, capture_output=True, timeout=180)
            self.assertNotEqual(baseline.returncode, 0, "The negative control unexpectedly obtained VCS metadata")
            self.assertIn(b"VCS", baseline.stderr)
            with mock.patch.object(go_runner, "HELPER", helper):
                metadata = runner.build_helper()
            self.assertTrue(runner.binary.is_file())
            self.assertEqual(metadata["go_version"], runner.host["GOVERSION"])
            build_info = runner.run([runner.go, "version", "-m", str(runner.binary)], helper)
            self.assertNotIn("vcs.revision=", build_info)
            self.assertNotIn("vcs.modified=", build_info)


if __name__ == "__main__":
    unittest.main()
