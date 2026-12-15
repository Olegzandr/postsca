"""Preflight failures must not change an already active profile store."""
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import unittest

from postsca.profile_store import ProfileStore
from tests.test_admission import ROOT, extract_package


class AdmissionOutputTests(unittest.TestCase):
    def test_existing_output_directory_is_rejected_before_registration(self):
        with tempfile.TemporaryDirectory(prefix=".admission-out-test-", dir=ROOT) as temp:
            work = Path(temp)
            package = extract_package(work)
            store = work / "profiles"
            shutil.copytree(ROOT / "tests/fixtures/registry", store)
            output = work / "existing-output-directory"
            output.mkdir()
            (output / "keep.txt").write_bytes(b"unchanged")

            def snapshot():
                return {p.relative_to(store).as_posix(): p.read_bytes()
                        for p in store.rglob("*") if p.is_file()}

            finding = {"cve": "CVE-2019-11254", "ecosystem": "Go", "component_name": "gopkg.in/yaml.v2"}
            before = snapshot()
            selected = ProfileStore(store).match(finding)
            self.assertEqual(selected["status"], "selected")
            self.assertNotEqual(selected["profile_id"], "cve-2019-11254:evidence-draft")
            result = subprocess.run([sys.executable, "-X", "utf8", "-m", "postsca", "admit",
                                     "--package", str(package), "--profiles", str(store),
                                     "--out", str(output)], cwd=ROOT, capture_output=True, timeout=60)
            self.assertEqual(result.returncode, 2)
            self.assertIn("существующий каталог", result.stderr.decode("utf-8"))
            self.assertEqual(result.stdout, b"")
            self.assertEqual(snapshot(), before)
            self.assertEqual(ProfileStore(store).match(finding), selected)
            self.assertEqual(list(output.iterdir()), [output / "keep.txt"])
            self.assertEqual((output / "keep.txt").read_bytes(), b"unchanged")
