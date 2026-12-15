"""Check prepare selection and byte provenance for a manual UTF-8 profile."""
import argparse
from codecs import BOM_UTF8
from hashlib import sha256
import json
from pathlib import Path
import subprocess
import sys
from tempfile import TemporaryDirectory
import unittest


ROOT = Path(__file__).resolve().parents[1]
SOURCE = ROOT / "tests/fixtures/registry"
REPORT = None


class ProfileBOMTests(unittest.TestCase):
    def test_prepare_selects_revision_and_hashes_its_original_bytes(self):
        index = json.loads((SOURCE / "index.json").read_bytes())
        entry, = [row for row in index["active"] if row["cve"] == "CVE-2019-11254"]
        self.assertEqual(entry["revision"], 2)
        index["active"] = [entry]
        original = (SOURCE / entry["path"]).read_bytes()
        self.assertFalse(original.startswith(BOM_UTF8))

        with TemporaryDirectory() as tmp:
            for name, prefix in (("plain", b""), ("bom", BOM_UTF8)):
                with self.subTest(encoding=name):
                    folder = (REPORT or Path(tmp)) / name
                    store = folder / "profiles"
                    profile = store / entry["path"]
                    profile.parent.mkdir(parents=True)
                    data = prefix + original
                    profile.write_bytes(data)
                    (store / "index.json").write_text(json.dumps(index, indent=2), encoding="utf-8")
                    output = folder / "prepared.json"
                    argv = [sys.executable, "-X", "utf8", "-m", "postsca", "prepare",
                            "--sca-format", "cyclonedx-json", "--sca", "tests/fixtures/sca-evidence/trivy-yaml-http.cdx.json",
                            "--profiles", str(store), "--out", str(output)]
                    run = subprocess.run(argv, cwd=ROOT, capture_output=True, timeout=60)
                    if REPORT:
                        (folder / "stdout.log").write_bytes(run.stdout)
                        (folder / "stderr.log").write_bytes(run.stderr)
                    self.assertEqual(run.returncode, 0, run.stderr)
                    finding, = json.loads(output.read_bytes())["findings"]
                    selected = finding["profile"]
                    expected_hash = sha256(data).hexdigest()
                    if REPORT:
                        record = {"argv": argv, "cwd": str(ROOT), "exit_code": run.returncode,
                                  "source_sha256": expected_hash, "source_bytes": len(data),
                                  "selection": selected}
                        (folder / "run.json").write_text(json.dumps(record, ensure_ascii=False, indent=2)
                                                         + "\n", encoding="utf-8")
                    self.assertEqual(profile.read_bytes(), data)
                    self.assertEqual(finding["cve"], entry["cve"])
                    self.assertEqual(selected["status"], "selected", selected)
                    self.assertEqual(selected["profile_id"], entry["profile_id"])
                    self.assertEqual(selected["revision"], entry["revision"])
                    self.assertEqual(selected["sha256"], expected_hash)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(add_help=False)
    parser.add_argument("--record", type=Path)
    options, remaining = parser.parse_known_args()
    REPORT = options.record.resolve() if options.record else None
    unittest.main(argv=[__file__, *remaining])
