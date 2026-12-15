"""Real replay of reviewed artifacts through fresh checks and admission."""
from __future__ import annotations

import hashlib
import json
from pathlib import Path
import shutil
import tempfile
import unittest
import zipfile

from postsca.llm_runners import ReplayRunner, RunnerResult

from tests.test_admission import ARCHIVE, EXPECTED_ID, EXPECTED_SHA, ROOT, mandatory_uncertainty


RECORDING = ROOT / "tests/fixtures/llm-profile"


def read_json(path):
    return json.loads(path.read_bytes())


def write_json(path, value):
    path.write_text(json.dumps(value, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")


def sha(data):
    return hashlib.sha256(data).hexdigest()


def snapshot(root):
    """Include both filenames and bytes, so rejected runs cannot hide new files."""
    return {path.relative_to(root).as_posix(): path.read_bytes()
            for path in root.rglob("*") if path.is_file()}


def mutate_recording(source, target, stage, artifact, transform):
    """Make an intentionally bad, but transport-integrity-valid response."""
    shutil.copytree(source, target)
    manifest = read_json(target / "manifest.json")
    row = next(row for row in manifest["stages"][stage]["artifacts"]
               if row["path"] == artifact)
    path = target / row["file"]
    path.write_bytes(transform(path.read_bytes()))
    row["sha256"] = sha(path.read_bytes())
    write_json(target / "manifest.json", manifest)
    return target


class ReplayFixtureTests(unittest.TestCase):
    def test_recording_is_faithful_archival_artifacts_and_only_technical_bindings(self):
        manifest = read_json(RECORDING / "manifest.json")
        self.assertEqual(manifest["origin"]["kind"], "archival_artifact_replay")
        self.assertIsNone(manifest["origin"]["model"])
        self.assertEqual(manifest["origin"]["archive_sha256"], sha(ARCHIVE.read_bytes()))
        with zipfile.ZipFile(ARCHIVE) as archive:
            for stage in manifest["stages"].values():
                self.assertIsNone(stage["model"])
                response = (RECORDING / stage["path"]).read_bytes()
                self.assertEqual(sha(response), stage["sha256"])
                self.assertEqual(response, archive.read(stage["archive_response_path"]))
                for row in stage["artifacts"]:
                    data = (RECORDING / row["file"]).read_bytes()
                    self.assertEqual(sha(data), row["sha256"])
                    self.assertEqual(data, archive.read(manifest["origin"]["archive_prefix"] + row["path"]))
        bindings = manifest["replay_bindings"]
        self.assertEqual(len(bindings), 41)
        self.assertTrue(all(row["pointer"].endswith("/sha256") for row in bindings))
        self.assertEqual({row["file"] for row in bindings}, {
            "reports/package-check.json", "reports/structural-check.json",
        })
        draft = read_json(RECORDING / "generate/artifacts/drafts/profile.json")
        self.assertEqual(draft["profile_id"], EXPECTED_ID)
        self.assertEqual(sha((RECORDING / "generate/artifacts/drafts/profile.json").read_bytes()), EXPECTED_SHA)


class ObservedReplay(ReplayRunner):
    def __init__(self, recording):
        super().__init__(recording)
        self.calls = []

    def run(self, stage, prompt, schema, output_dir, context_dir, **kwargs):
        self.calls.append({
            "stage": stage,
            "context": Path(context_dir).resolve(),
            "draft_present": (Path(context_dir) / "drafts/profile.json").exists(),
            "verification_present": (Path(context_dir) / "reports/verification.json").exists(),
        })
        return super().run(stage, prompt, schema, output_dir, context_dir, **kwargs)


class ProfilePipelineTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        from postsca.profile_pipeline import run_pipeline
        cls.pipeline = staticmethod(run_pipeline)
        cls.temporary = tempfile.TemporaryDirectory(prefix=".profile-pipeline-", dir=ROOT)
        cls.addClassCleanup(cls.temporary.cleanup)
        cls.directory = Path(cls.temporary.name)
        cls.baseline_work = cls.directory / "positive"
        cls.baseline_store = cls.directory / "store"
        cls.runner = ObservedReplay(RECORDING)
        cls.result = cls.pipeline(ARCHIVE, cls.baseline_work, cls.baseline_store, cls.runner)

    def setUp(self):
        self.case = Path(tempfile.mkdtemp(prefix="case-", dir=self.directory))
        self.store = self.case / "store"
        shutil.copytree(self.baseline_store, self.store)

    def assert_selected(self):
        from postsca.profile_store import ProfileStore
        selected = ProfileStore(self.store).match({
            "cve": "CVE-2019-11254", "ecosystem": "Go",
            "component_name": "gopkg.in/yaml.v2", "diagnostics": [],
        })
        self.assertEqual(selected["status"], "selected", selected)
        self.assertEqual(selected["profile_id"], EXPECTED_ID)
        self.assertEqual(selected["revision"], 1)
        self.assertEqual(selected["sha256"], EXPECTED_SHA)

    def run_negative(self, recording):
        before = snapshot(self.store)
        result = self.pipeline(ARCHIVE, self.case / "work", self.store, ReplayRunner(recording))
        self.assertIn(result["status"], {"rejected", "failed"}, result)
        self.assertEqual(snapshot(self.store), before)
        self.assert_selected()
        return result

    def test_replay_registers_reviewed_bytes_with_partial_admission(self):
        self.assertEqual(self.result["status"], "admitted", self.result)
        self.assert_selected()
        package = self.baseline_work / "package"
        self.assertEqual(sha((package / "drafts/profile.json").read_bytes()), EXPECTED_SHA)
        self.assertEqual((package / "drafts/generation-report.json").read_bytes(),
                         (RECORDING / "generate/artifacts/drafts/generation-report.json").read_bytes())
        report = read_json(package / "reports/verification.json")
        self.assertEqual(report["gates"]["recommendation"], "eligible_partial")
        self.assertEqual({row["id"] for row in report["checks"] if row["status"] == "unverified"},
                         {"symbols.html_trace_gap", "coverage.completeness_not_proven"})

    def test_two_stages_have_independent_contexts_and_fresh_output_slots(self):
        self.assertEqual([call["stage"] for call in self.runner.calls], ["generate", "verify"])
        generate, verify = self.runner.calls
        self.assertNotEqual(generate["context"], verify["context"])
        self.assertFalse(generate["draft_present"])
        self.assertFalse(generate["verification_present"])
        self.assertTrue(verify["draft_present"])
        self.assertFalse(verify["verification_present"])

    def test_same_saved_package_admits_existing_without_store_changes(self):
        from postsca.admission_store import register_admission
        from postsca.admission_validation import validate_admission
        before = snapshot(self.store)
        result = register_admission(self.store, validate_admission(self.baseline_work / "package"))
        self.assertEqual(result["registration"]["status"], "existing", result)
        self.assertEqual(snapshot(self.store), before)
        self.assert_selected()

    def test_corrupt_model_json_refuses_without_altering_active_store(self):
        recording = mutate_recording(RECORDING, self.case / "recording", "generate",
                                     "drafts/profile.json", lambda _: b'{"profile_id":')
        self.run_negative(recording)

    def test_negative_second_review_refuses_without_altering_active_store(self):
        def mutate(raw):
            report = json.loads(raw)
            mandatory_uncertainty(report)
            report["gates"]["recommendation"] = "draft_only"
            report["gates"]["scenarios"][0]["gate"].update(
                status="unverified", blocking_check_ids=["parameter.shape.expected_literal"],
                reason="The second reviewer did not substantiate the mandatory input class.")
            return (json.dumps(report, ensure_ascii=False, indent=2) + "\n").encode("utf-8")
        recording = mutate_recording(RECORDING, self.case / "recording", "verify",
                                     "reports/verification.json", mutate)
        self.run_negative(recording)

    def test_recording_integrity_error_refuses_without_altering_store(self):
        recording = self.case / "recording"
        shutil.copytree(RECORDING, recording)
        path = recording / "generate/artifacts/drafts/profile.json"
        path.write_bytes(path.read_bytes() + b"\n")
        self.run_negative(recording)

    def changed_draft_recording(self, *, update_generation=False):
        def change_extent(raw):
            self.assertEqual(raw.count(b'"extent": "choose"'), 1)
            return raw.replace(b'"extent": "choose"', b'"extent": "influence"')
        recording = mutate_recording(RECORDING, self.case / "recording", "generate",
                                     "drafts/profile.json", change_extent)
        if update_generation:
            manifest = read_json(recording / "manifest.json")
            row = next(row for row in manifest["stages"]["generate"]["artifacts"]
                       if row["path"] == "drafts/generation-report.json")
            path = recording / row["file"]
            report = read_json(path)
            report["draft"]["sha256"] = sha((recording / "generate/artifacts/drafts/profile.json").read_bytes())
            write_json(path, report)
            row["sha256"] = sha(path.read_bytes())
            write_json(recording / "manifest.json", manifest)
        return recording

    def assert_binding_failure(self, result, report, pointer, recording):
        self.assertEqual(result["status"], "failed")
        self.assertFalse(result["admission_invoked"])
        self.assertEqual(result["replay_bindings"], [])
        diagnostic = result["diagnostics"][0]
        self.assertEqual(diagnostic["code"], "profile_sha256_mismatch")
        self.assertEqual(diagnostic["report"], report)
        self.assertEqual(diagnostic["pointer"], pointer)
        self.assertEqual(diagnostic["expected"], EXPECTED_SHA)
        self.assertEqual(diagnostic["actual"], sha((recording / "generate/artifacts/drafts/profile.json").read_bytes()))
        stage = "generate" if pointer == "/draft/sha256" else "verify"
        self.assertEqual((self.case / "work/package" / report).read_bytes(),
                         (recording / stage / "artifacts" / report).read_bytes())

    def test_changed_draft_with_old_generation_binding_refuses_before_rebinding(self):
        recording = self.changed_draft_recording()
        result = self.run_negative(recording)
        self.assert_binding_failure(result, "drafts/generation-report.json", "/draft/sha256", recording)
        self.assertEqual([row["stage"] for row in result["stages"]], ["generate"])

    def test_changed_draft_with_old_verification_binding_refuses_before_rebinding(self):
        recording = self.changed_draft_recording(update_generation=True)
        result = self.run_negative(recording)
        self.assert_binding_failure(result, "reports/verification.json", "/subject/sha256", recording)
        self.assertEqual([row["stage"] for row in result["stages"]], ["generate", "verify"])

    def test_replay_cannot_change_semantic_status_through_a_hash_binding(self):
        recording = self.case / "recording"
        shutil.copytree(RECORDING, recording)
        manifest = read_json(recording / "manifest.json")
        manifest["replay_bindings"].append({
            "stage": "verify", "artifact": "reports/verification.json",
            "pointer": "/checks/0/status", "file": "drafts/profile.json",
        })
        write_json(recording / "manifest.json", manifest)
        self.run_negative(recording)

    def test_non_replay_wrong_subject_hash_is_rejected_without_repair(self):
        class WrongBindingRunner:
            """Fake model for this negative test; deliberately not ReplayRunner."""
            model = "test-double"

            def run(self, stage, prompt, schema, output_dir, context_dir, **kwargs):
                del prompt, schema, kwargs
                context_dir, output_dir = Path(context_dir), Path(output_dir)
                output_dir.mkdir(parents=True)
                if stage == "generate":
                    profile = (RECORDING / "generate/artifacts/drafts/profile.json").read_bytes()
                    report = read_json(RECORDING / "generate/artifacts/drafts/generation-report.json")
                    # The fake model declares only inputs actually supplied in this context.
                    report["inputs"] = [row for row in report["inputs"]
                                        if (context_dir / row["path"]).is_file()]
                    artifacts = {"drafts/profile.json": profile,
                                 "drafts/generation-report.json":
                                 (json.dumps(report, ensure_ascii=False, indent=2) + "\n").encode("utf-8")}
                else:
                    report = read_json(RECORDING / "verify/artifacts/reports/verification.json")
                    for binding in read_json(RECORDING / "manifest.json")["replay_bindings"]:
                        if binding["stage"] != "verify":
                            continue
                        parts = binding["pointer"].strip("/").split("/")
                        value = report
                        for part in parts[:-1]:
                            value = value[int(part)] if isinstance(value, list) else value[part]
                        value[parts[-1]] = sha((context_dir / binding["file"]).read_bytes())
                    report["subject"]["sha256"] = "0" * 64
                    artifacts = {"reports/verification.json":
                                 (json.dumps(report, ensure_ascii=False, indent=2) + "\n").encode("utf-8")}
                return RunnerResult("Explicit negative test double.",
                                    {"mode": "test", "model_call_performed": False}, artifacts)

        before = snapshot(self.store)
        work = self.case / "work"
        result = self.pipeline(ARCHIVE, work, self.store, WrongBindingRunner())
        self.assertEqual(result["status"], "failed", result)
        report = read_json(work / "package/reports/verification.json")
        self.assertEqual(report["subject"]["sha256"], "0" * 64)
        self.assertEqual(result["replay_bindings"], [])
        self.assertEqual(snapshot(self.store), before)
        self.assert_selected()


if __name__ == "__main__":
    unittest.main()
