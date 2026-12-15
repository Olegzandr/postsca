"""The shape extension must not rewrite historical profiles or contracts."""
import hashlib
import json
from pathlib import Path
import unittest

ROOT = Path(__file__).resolve().parents[1]


class ShapeCompatibilityTests(unittest.TestCase):
    def test_request_input_extension_preserves_the_original_http_contracts(self):
        baseline = ROOT / "tests/fixtures/legacy-schemas"
        current = ROOT / "postsca/schemas/analysis/2.0.0"
        extensions = (
            ("http-path.schema.json", ("properties", "model"),
             "http-admitted-body/1", "http-request-input/1"),
            ("session-capabilities.schema.json",
             ("$defs", "httpControl", "properties", "binding", "properties", "source"),
             "http_request_body", "http_request_input"),
        )
        for name, keys, original, added in extensions:
            with self.subTest(schema=name):
                expected = json.loads((baseline / name).read_bytes())
                node = expected
                for key in keys:
                    node = node[key]
                self.assertEqual(node, {"const": original})
                del node["const"]
                node["enum"] = [original, added]
                self.assertEqual(json.loads((current / name).read_bytes()), expected)

    def test_all_previous_profile_and_schema_bytes_are_pinned(self):
        manifest = json.loads((ROOT / "tests/fixtures/shape-protected-resources.json").read_bytes())
        for row in manifest["files"]:
            with self.subTest(path=row["path"]):
                self.assertEqual(hashlib.sha256((ROOT / row["path"]).read_bytes()).hexdigest(), row["sha256"])


if __name__ == "__main__":
    unittest.main()
