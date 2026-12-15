"""Version compatibility for new Go drafts, independently approved packages and existing profiles."""
import copy
import hashlib
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import Mock, patch

from postsca.admission_validation import require_go_version_contract
from postsca.profile_pipeline import generate_go_profile
from postsca.profile_store import ProfileStore


ROOT = Path(__file__).resolve().parents[1]
FIXTURE = ROOT / "tests/fixtures/stage3-operation/profiles/function/1.json"


class GoVersionAdmissionTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory(dir=ROOT)
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)
        self.profile = json.loads(FIXTURE.read_bytes())
        self.identifier = self.profile["vulnerability"]["id"]
        self.component = self.profile["components"][0]["name"]
        self.profile["profile_id"] = f"{self.identifier.lower()}:go:{self.component}"
        self.store = self.root / "registry"

    def test_invalid_drafts_preserve_the_original_bytes_and_never_activate(self):
        package = self.root / "sources"
        package.mkdir()
        (package / "package-manifest.json").write_bytes(b"{}")
        target = {"cve": self.identifier, "ecosystem": "Go", "component": self.component}
        bundle = {"target": target, "component_confirmed": True, "aliases": [], "sources": [], "fragments": [], "gaps": []}
        for origin, scheme in (("generated", "opaque"), ("submitted", "semver"), ("submitted", "unknown-comparator")):
            with self.subTest(origin=origin):
                self.profile["components"][0]["affected"]["scheme"] = scheme
                raw = (json.dumps(self.profile) + "\r\n").encode()
                model = Mock(return_value={"profile": self.profile, "unresolved": [], "conflicts": []})
                work = self.root / f"{origin}-{scheme}"
                with patch("postsca.go_profile_sources.load_sources", return_value=bundle):
                    result = generate_go_profile(cve=self.identifier, component=self.component, source_dir=package,
                                                 work=work, profiles=self.store, model=model,
                                                 draft=raw if origin == "submitted" else None)
                self.assertEqual(result["status"], "draft_only", result)
                for part in ("/components/0/affected/scheme", "'go'", repr(scheme)):
                    self.assertIn(part, result["reason"])
                self.assertEqual(json.loads((work / "decision.json").read_bytes())["reason"], result["reason"])
                stored = (work / "drafts/profile.json").read_bytes()
                if origin == "submitted":
                    self.assertEqual(stored, raw)
                    model.assert_not_called()
                else:
                    self.assertEqual(json.loads(stored)["components"][0]["affected"]["scheme"], scheme)
                    self.assertEqual([call.args[0] for call in model.call_args_list], ["generate"])
                self.assertFalse(self.store.exists())

    def test_noncanonical_boundaries_and_fix_are_identified_in_every_go_component(self):
        non_go = {"ecosystem": "npm", "affected": {"scheme": "semver"}}
        self.profile["components"].insert(0, non_go)
        require_go_version_contract(self.profile)
        for field, pointer in (("lower", "intervals/0/lower/value"), ("upper", "intervals/0/upper/value"),
                               ("fixed_releases", "fixed_releases/0")):
            with self.subTest(field=field):
                document = copy.deepcopy(self.profile)
                affected = document["components"][1]["affected"]
                if field == "fixed_releases":
                    affected[field] = ["1.2.3"]
                else:
                    affected["intervals"][0][field]["value"] = "1.2.3"
                with self.assertRaises(ValueError) as error:
                    require_go_version_contract(document)
                self.assertIn("/components/1/affected/" + pointer, str(error.exception))
                self.assertIn("1.2.3", str(error.exception))

    def test_admit_rejects_even_a_bound_positive_review_and_keeps_historical_revision(self):
        self.store.mkdir()
        self.profile["components"][0]["affected"]["scheme"] = "semver"
        old = self.store / "1.json"
        old.write_text(json.dumps(self.profile), encoding="utf-8")
        row = {"cve": self.identifier, "ecosystem": "Go", "component": self.component,
               "profile_id": self.profile["profile_id"], "revision": 1, "path": old.name}
        index = self.store / "index.json"
        original_index = json.dumps({"store_version": 1, "active": [row]}).encode()
        index.write_bytes(original_index)

        package = self.root / "submission"
        (package / "drafts").mkdir(parents=True)
        (package / "reports").mkdir()
        self.profile["revision"] = 2
        raw = json.dumps(self.profile).encode()
        (package / "drafts/profile.json").write_bytes(raw)
        subject = {key: self.profile[key] for key in ("profile_id", "revision", "schema_version", "catalog_version")}
        subject.update(path="drafts/profile.json", sha256=hashlib.sha256(raw).hexdigest())
        (package / "reports/verification.json").write_text(json.dumps({
            "subject": subject, "gates": {"recommendation": "eligible_complete"}}), encoding="utf-8")
        (package / "package-manifest.json").write_bytes(b"{}")
        decision = self.root / "decision.json"
        run = subprocess.run([sys.executable, "-m", "postsca", "admit", "--package", str(package),
                              "--profiles", str(self.store), "--out", str(decision)], cwd=ROOT, capture_output=True)
        self.assertEqual(run.returncode, 2)
        rejected = json.loads(decision.read_bytes())
        self.assertFalse(rejected["activation_allowed"])
        self.assertIn("/components/0/affected/scheme", rejected["reason"])
        self.assertEqual(index.read_bytes(), original_index)
        existing = ProfileStore(self.store).match({"cve": self.identifier, "ecosystem": "Go",
                                                  "component_name": self.component})
        self.assertEqual(existing["status"], "selected")
        self.assertEqual(existing["revision"], 1)
