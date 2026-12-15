"""Сверка рабочего реестра без вызова моделей и без записи в profiles/."""
from hashlib import sha256
import json
from pathlib import Path
import unittest

from postsca.profile_store import ProfileStore


REGISTRY = Path(__file__).resolve().parents[1] / "profiles"


class DistributionTests(unittest.TestCase):
    def test_active_revisions_and_decisions(self):
        active = json.loads((REGISTRY / "index.json").read_bytes())["active"]
        self.assertTrue(active)
        store = ProfileStore(REGISTRY)
        self.assertFalse(store.diagnostics, store.diagnostics)
        for entry in active:
            advisory = entry.get("cve") or entry["advisory_id"]
            with self.subTest(advisory=advisory, component=entry["component"]):
                selected = store.match({"vulnerability_id": advisory, "ecosystem": entry["ecosystem"],
                                        "component_name": entry["component"]})
                self.assertEqual(selected["status"], "selected", selected)
                for key in ("profile_id", "revision", "decision_sha256"):
                    self.assertEqual(selected[key], entry[key])
                path = REGISTRY / entry["path"]
                self.assertEqual(Path(selected["path"]), path)
                receipt = path.with_suffix(".decision").read_bytes()
                self.assertEqual(sha256(receipt).hexdigest(), entry["decision_sha256"])
                profile_hash = sha256(path.read_bytes()).hexdigest()
                self.assertEqual(json.loads(receipt)["profile_sha256"], profile_hash)
                self.assertEqual(selected["sha256"], profile_hash)
