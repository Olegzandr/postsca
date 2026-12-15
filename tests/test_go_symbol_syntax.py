"""Concrete Go package names must be safe, unambiguous import paths."""
import copy
import json
from pathlib import Path
import unittest

from postsca.analysis_protocol import ProtocolError, operation_request
from postsca.profile_bindings import valid_go_package
from postsca.profile_validation import validate_profile


ROOT = Path(__file__).resolve().parents[1]


class GoPackageSyntaxTests(unittest.TestCase):
    def test_pinned_import_path_character_and_element_rules(self):
        for path in ("gopkg.in/yaml.v2", "example.org/mod/pkg", "example.org/mod/g++",
                     "example.org/mod/_private", "example.org/mod/~source", "example.org/mod/a..b"):
            with self.subTest(path=path):
                self.assertTrue(valid_go_package(path))
        for path in ("example.org/mod/\ud800", "example.org/mod/a\u00a0b", "example.org/mod/@bad",
                     "example.org/mod/a;b", "example.org/mod/Код", "example.org/mod/pkg.",
                     "example.org/mod/CON.txt", "example.org/mod/short~1", "example.org/mod/..",
                     "example.org/mod/....", "example.org//mod", "/example.org/mod",
                     "example.org/mod/", "-example.org/mod", "example.org/mod/p%20q"):
            with self.subTest(path=path):
                self.assertFalse(valid_go_package(path))

    def test_invalid_package_is_diagnosed_before_utf8_transport(self):
        base = json.loads((ROOT / "tests/fixtures/analysis/operation-profile.json").read_bytes())
        base.update(schema_version="0.2.0", catalog_version="0.2.0", **{"$schema": "urn:vkr:cve-profile:schema:0.2.0"})
        scenario = base["scenarios"][0]
        condition = scenario["conditions"][0]
        selector = scenario["bindings"][0]["selector"]
        component = next(item for item in base["components"] if item["id"] == selector["component"])
        for suffix in ("\ud800", "a\u00a0b", "@bad", "a;b"):
            with self.subTest(suffix=suffix):
                profile = copy.deepcopy(base)
                profile["scenarios"][0]["bindings"][0]["selector"]["package"] = component["name"] + "/" + suffix
                errors = validate_profile(profile)
                self.assertIn("GO_PACKAGE", {error["code"] for error in errors}, errors)
                self.assertIn("/scenarios/0/bindings/0/selector/package", [error["pointer"] for error in errors])
                with self.assertRaises(ProtocolError):
                    operation_request(profile, scenario["id"], condition["id"], request_id="invalid-package",
                                      project_ref={"directory": str(ROOT), "package": ".", "tags": []})

    def test_stdlib_name_does_not_bypass_component_module_scope(self):
        profile = json.loads((ROOT / "tests/fixtures/analysis/operation-profile.json").read_bytes())
        profile.update(schema_version="0.2.0", catalog_version="0.2.0",
                       **{"$schema": "urn:vkr:cve-profile:schema:0.2.0"})
        profile["components"][0]["name"] = "stdlib"
        profile["components"][0].pop("purl", None)
        profile["scenarios"][0]["bindings"][0]["selector"]["package"] = "fmt"
        self.assertIn("PACKAGE_COMPONENT", {error["code"] for error in validate_profile(profile)})


if __name__ == "__main__":
    unittest.main()
