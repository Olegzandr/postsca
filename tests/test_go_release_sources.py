import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from postsca.go_release_sources import _pinned_archive


class GoReleaseArchiveTests(unittest.TestCase):
    @patch("postsca.go_release_sources.subprocess.run")
    def test_unlisted_release_is_never_requested(self, run):
        with self.assertRaisesRegex(ValueError, "not pinned"):
            _pinned_archive("example.org/unlisted", "v1.0.0")
        run.assert_not_called()

    @patch("postsca.go_release_sources.shutil.which", return_value="go")
    @patch("postsca.go_release_sources.subprocess.run")
    def test_download_metadata_must_match_the_exact_request(self, run, which):
        run.return_value.stdout = b'{"Path":"gopkg.in/yaml.v2","Version":"v2.2.8","Zip":"other.zip"}'
        with self.assertRaisesRegex(ValueError, "Unexpected Go release metadata"):
            _pinned_archive("gopkg.in/yaml.v2", "v2.2.7")
        self.assertEqual(run.call_args.args[0][1:], ["mod", "download", "-json", "gopkg.in/yaml.v2@v2.2.7"])
        self.assertEqual(run.call_args.kwargs["env"]["GOWORK"], "off")

    @patch("postsca.go_release_sources.shutil.which", return_value="go")
    @patch("postsca.go_release_sources.subprocess.run")
    def test_tampered_zip_of_the_expected_size_is_rejected(self, run, which):
        module, version = "gopkg.in/yaml.v2", "v2.2.7"
        pins = Path(__file__).resolve().parents[1] / "postsca/go_release_pins.json"
        size = json.loads(pins.read_bytes())[f"{module}@{version}"]["size"]
        with tempfile.TemporaryDirectory() as work:
            path = Path(work) / f"{version}.zip"
            path.write_bytes(bytes(size))
            run.return_value.stdout = json.dumps({"Path": module, "Version": version, "Zip": str(path)}).encode()
            with self.assertRaisesRegex(ValueError, "archive mismatch"):
                _pinned_archive(module, version)
