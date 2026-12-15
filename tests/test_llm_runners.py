import hashlib
import json
import os
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from postsca.llm_runners import ReplayRunner, RunnerError


ROOT = Path(__file__).resolve().parents[1]


def sha(data):
    return hashlib.sha256(data).hexdigest()


class RunnerTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(prefix="llm-runner-", dir=ROOT)
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.context = self.root / "context"
        self.context.mkdir()
        self.recording = self.root / "recording"
        self.recording.mkdir()

    def recording_entry(self, response=b"archived final response", artifact=b'{"profile_id":"x"}'):
        (self.recording / "response.txt").write_bytes(response)
        (self.recording / "profile.json").write_bytes(artifact)
        manifest = {
            "format_version": 1, "origin": {"kind": "archival_artifact_replay"},
            "stages": {"generate": {
                "path": "response.txt", "sha256": sha(response), "model": None,
                "artifacts": [{"path": "drafts/profile.json", "file": "profile.json", "sha256": sha(artifact)}],
            }},
        }
        self.write_manifest(manifest)
        return manifest

    def write_manifest(self, manifest):
        (self.recording / "manifest.json").write_text(json.dumps(manifest), encoding="utf-8")

    def replay(self):
        return ReplayRunner(self.recording).run("generate", "prompt", None,
            self.root / "output", self.context, artifact_paths=("drafts/profile.json",))

    def test_replay_preserves_bytes_and_marks_no_model_call(self):
        raw = b'{\n "a": 1\n}\n'
        self.recording_entry(artifact=raw)
        result = self.replay()
        self.assertEqual(raw, result.artifacts["drafts/profile.json"])
        self.assertFalse(result.metadata["model_call_performed"])
        self.assertEqual("replay", result.metadata["mode"])
        self.assertIsNone(result.metadata["recorded_model"])
        self.assertFalse((self.context / "drafts/profile.json").exists())
        self.assertEqual(raw, (self.root / "output/artifacts/drafts/profile.json").read_bytes())

    def test_replay_does_not_repair_invalid_json(self):
        self.recording_entry(artifact=b'{ broken JSON')
        self.assertEqual(b'{ broken JSON', self.replay().artifacts["drafts/profile.json"])

    def test_replay_tampering_fails_and_logs_attempt(self):
        self.recording_entry()
        (self.recording / "profile.json").write_bytes(b"changed")
        with self.assertRaisesRegex(RunnerError, "SHA-256 mismatch"):
            self.replay()
        metadata = json.loads((self.root / "output/metadata.json").read_text())
        self.assertEqual("failed", metadata["status"])
        self.assertFalse(metadata["model_call_performed"])

    def test_replay_rejects_path_escape(self):
        manifest = self.recording_entry()
        manifest["stages"]["generate"]["path"] = "../outside.txt"
        self.write_manifest(manifest)
        with self.assertRaisesRegex(RunnerError, "inside its context"):
            self.replay()

    def test_replay_requires_exact_artifact_set(self):
        manifest = self.recording_entry()
        manifest["stages"]["generate"]["artifacts"] = []
        self.write_manifest(manifest)
        with self.assertRaisesRegex(RunnerError, "artifact set"):
            self.replay()

    def test_replay_does_not_overwrite_prior_run(self):
        self.recording_entry()
        self.replay()
        before = (self.root / "output/metadata.json").read_bytes()
        with self.assertRaisesRegex(RunnerError, "empty"):
            self.replay()
        self.assertEqual(before, (self.root / "output/metadata.json").read_bytes())

    def test_secret_in_prompt_is_never_written(self):
        self.recording_entry()
        secret = "unit-test-secret-7a4ed"
        with patch.dict(os.environ, {"OPENAI_API_KEY": secret}):
            with self.assertRaisesRegex(RunnerError, "credentials"):
                ReplayRunner(self.recording).run("generate", f"prompt {secret}", None,
                                                  self.root / "output", self.context)
        self.assertFalse(any((self.root / "output").iterdir()))

    def test_replay_rejects_secret_in_recorded_outputs(self):
        secret = "unit-test-secret-7a4ed"
        for field in ("artifact", "response"):
            with self.subTest(field=field), patch.dict(os.environ, {"PROVIDER_TOKEN": secret}):
                self.recording_entry(**{field: secret.encode()})
                output = self.root / field
                with self.assertRaisesRegex(RunnerError, "Credential detected"):
                    ReplayRunner(self.recording).run("generate", "prompt", None, output,
                                                      self.context, artifact_paths=("drafts/profile.json",))
                self.assertEqual("failed", json.loads((output / "metadata.json").read_bytes())["status"])
                for path in output.rglob("*"):
                    if path.is_file():
                        self.assertNotIn(secret.encode(), path.read_bytes())

    def test_replay_rejects_duplicate_artifact(self):
        manifest = self.recording_entry()
        manifest["stages"]["generate"]["artifacts"] *= 2
        self.write_manifest(manifest)
        with self.assertRaisesRegex(RunnerError, "Duplicate replay artifact"):
            self.replay()


if __name__ == "__main__":
    unittest.main()
