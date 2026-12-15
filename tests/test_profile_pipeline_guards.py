"""Small controller guard tests, independent of the expensive evidence replay."""
from contextlib import ExitStack
import hashlib
import json
from pathlib import Path
import subprocess
import tempfile
import unittest
from unittest.mock import patch

from postsca.llm_runners import RunnerError, RunnerResult
from postsca.profile_pipeline import _bindings, frozen_copy, run_pipeline


ROOT = Path(__file__).resolve().parents[1]


def digest(data):
    return hashlib.sha256(data).hexdigest()


def write_json(path, data):
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(data) + "\n", encoding="utf-8")


class StubRunner:
    model = "unit-test-model"

    def __init__(self, mutation=None, failure=False):
        self.calls = []
        self.mutation, self.failure = mutation, failure

    def run(self, stage, prompt, schema, output_dir, context_dir, *, artifact_paths):
        self.calls.append((stage, context_dir, {
            path.relative_to(context_dir).as_posix(): path.read_bytes()
            for path in context_dir.rglob("*") if path.is_file()
        }))
        output_dir.mkdir(parents=True)
        if self.failure:
            metadata = {"stage": stage, "status": "failed", "error": "provider unavailable",
                        "mode": "live", "model_call_attempted": True}
            write_json(output_dir / "metadata.json", metadata)
            raise RunnerError("provider unavailable")
        if self.mutation:
            self.mutation(context_dir)
        draft = b'{"profile_id":"new"}\n'
        if stage == "generate":
            report = {"status": "draft_ready_for_review", "draft": {"sha256": digest(draft)}}
            artifacts = {"drafts/profile.json": draft,
                         "drafts/generation-report.json": (json.dumps(report) + "\n").encode()}
        else:
            report = {"subject": {"sha256": digest((context_dir / "drafts/profile.json").read_bytes())}}
            artifacts = {"reports/verification.json": (json.dumps(report) + "\n").encode()}
        return RunnerResult("done", {"stage": stage, "status": "completed"}, artifacts)


class PipelineGuardTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory(prefix="pipeline-guards-", dir=ROOT)
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)
        self.source = self.root / "source"
        self.source.mkdir()
        files = []
        for relative in ("tasks/generate.md", "tasks/verify.md", "original/source.txt"):
            data = ("frozen: " + relative + "\n").encode()
            path = self.source / relative
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_bytes(data)
            files.append({"path": relative, "sha256": digest(data), "size": len(data)})
        self.manifest = {"target": {"cve": "CVE-2019-11254", "ecosystem": "Go",
                                    "module": "gopkg.in/yaml.v2"}, "files": files}
        write_json(self.source / "package-manifest.json", self.manifest)
        write_json(self.source / "drafts/profile.json", {"historical": True})
        write_json(self.source / "reports/verification.json", {"historical": True})
        self.work, self.store = self.root / "work", self.root / "store"
        self.store.mkdir()
        (self.store / "index.json").write_bytes(b'{"active":"unchanged"}\n')

    def controller_mocks(self):
        stack = ExitStack()
        self.addCleanup(stack.close)

        def integrity(package, write=True):
            report = {"integrity_status": "passed", "summary": {}}
            if write:
                write_json(package / "reports/package-check.json", report)
            return report

        def structure(package):
            report = {"profile": {"sha256": digest((package / "drafts/profile.json").read_bytes())}}
            write_json(package / "reports/structural-check.json", report)
            return report, 0

        stack.enter_context(patch("postsca.profile_pipeline.verify_package", side_effect=integrity))
        stack.enter_context(patch("postsca.profile_pipeline.check_profile", side_effect=structure))
        stack.enter_context(patch("postsca.profile_pipeline.validate_generation",
                                  return_value={"status": "draft_ready_for_review"}))
        stack.enter_context(patch("postsca.profile_pipeline.validate_verification_schema"))
        return stack.enter_context(patch("postsca.profile_pipeline.subprocess.run",
            return_value=subprocess.CompletedProcess([], 0, b"", b"")))

    def test_frozen_copy_omits_historical_outputs_and_preserves_input_bytes(self):
        target = self.root / "copy"
        frozen_copy(self.source, target)
        self.assertFalse((target / "drafts/profile.json").exists())
        self.assertFalse((target / "reports/verification.json").exists())
        for row in self.manifest["files"]:
            self.assertEqual((self.source / row["path"]).read_bytes(), (target / row["path"]).read_bytes())

    def test_frozen_copy_rejects_changed_input(self):
        (self.source / "original/source.txt").write_bytes(b"tampered")
        with self.assertRaisesRegex(ValueError, "hash/size mismatch"):
            frozen_copy(self.source, self.root / "copy")

    def test_model_input_mutation_blocks_admission_and_keeps_original(self):
        admit = self.controller_mocks()
        original = (self.source / "tasks/generate.md").read_bytes()
        store = (self.store / "index.json").read_bytes()
        runner = StubRunner(mutation=lambda context: (context / "tasks/generate.md").write_bytes(b"changed"))
        result = run_pipeline(self.source, self.work, self.store, runner)
        self.assertEqual("failed", result["status"])
        self.assertIn("changed supplied input", result["error"])
        self.assertFalse(result["admission_invoked"])
        admit.assert_not_called()
        self.assertEqual(original, (self.source / "tasks/generate.md").read_bytes())
        self.assertEqual(store, (self.store / "index.json").read_bytes())

    def test_fresh_contexts_pass_current_draft_without_historical_review(self):
        admit = self.controller_mocks()
        runner = StubRunner()
        result = run_pipeline(self.source, self.work, self.store, runner)
        self.assertEqual("admitted", result["status"], result)
        self.assertEqual(["generate", "verify"], [row[0] for row in runner.calls])
        generation, verification = runner.calls
        self.assertNotEqual(generation[1], verification[1])
        self.assertNotIn("drafts/profile.json", generation[2])
        self.assertNotIn("reports/verification.json", verification[2])
        self.assertEqual(b'{"profile_id":"new"}\n', verification[2]["drafts/profile.json"])
        self.assertEqual(digest(verification[2]["drafts/profile.json"]), result["profile_sha256"])
        admit.assert_called_once()

    def test_failed_runner_is_linked_from_persisted_journal(self):
        admit = self.controller_mocks()
        result = run_pipeline(self.source, self.work, self.store, StubRunner(failure=True))
        self.assertEqual("failed", result["status"])
        self.assertFalse(result["admission_invoked"])
        admit.assert_not_called()
        persisted = json.loads((self.work / "runs.json").read_bytes())
        self.assertEqual(1, len(persisted["stages"]), "Failed calls must remain linked in runs.json")
        stage = persisted["stages"][0]
        self.assertEqual("generate", stage["stage"])
        self.assertEqual("stages/generate", stage["log_directory"])
        self.assertEqual("failed", stage["metadata"]["status"])

    def test_existing_work_is_rejected_without_changes(self):
        self.work.mkdir()
        marker = self.work / "runs.json"
        marker.write_bytes(b"previous run\n")
        with self.assertRaisesRegex(ValueError, "new work directory"):
            run_pipeline(self.source, self.work, self.store, StubRunner())
        self.assertEqual(b"previous run\n", marker.read_bytes())

    def test_store_inside_model_work_is_rejected_before_creation(self):
        with self.assertRaisesRegex(ValueError, "Store .*model work directory"):
            run_pipeline(self.source, self.work, self.work / "store", StubRunner())
        self.assertFalse(self.work.exists())

    def test_store_inside_directory_input_is_rejected_without_changes(self):
        before = {path.relative_to(self.source).as_posix(): path.read_bytes()
                  for path in self.source.rglob("*") if path.is_file()}
        with self.assertRaises(ValueError):
            run_pipeline(self.source, self.work, self.source / "store", StubRunner())
        self.assertFalse(self.work.exists())
        self.assertEqual(before, {path.relative_to(self.source).as_posix(): path.read_bytes()
                                 for path in self.source.rglob("*") if path.is_file()})

    def test_replay_binding_out_of_range_pointer_is_a_controlled_error(self):
        package = self.root / "binding-package"
        write_json(package / "reports/verification.json", {"checks": []})
        manifest = {"replay_bindings": [{
            "stage": "verify", "artifact": "reports/verification.json",
            "pointer": "/checks/99999/evidence/0/sha256", "file": "reports/package-check.json",
        }]}
        before = (package / "reports/verification.json").read_bytes()
        with self.assertRaises(ValueError):
            _bindings(package, manifest, "verify")
        self.assertEqual(before, (package / "reports/verification.json").read_bytes())

    def test_replay_cannot_rebind_profile_or_generation_report_hashes(self):
        package = self.root / "binding-package"
        write_json(package / "reports/verification.json", {"subject": {}})
        before = (package / "reports/verification.json").read_bytes()
        for relative in ("drafts/profile.json", "drafts/generation-report.json"):
            with self.subTest(file=relative):
                manifest = {"replay_bindings": [{
                    "stage": "verify", "artifact": "reports/verification.json",
                    "pointer": "/subject/sha256", "file": relative,
                }]}
                with self.assertRaisesRegex(ValueError, "only declared technical"):
                    _bindings(package, manifest, "verify")
                self.assertEqual(before, (package / "reports/verification.json").read_bytes())


if __name__ == "__main__":
    unittest.main()
