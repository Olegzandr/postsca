"""A control check needs an unambiguous source selected in the same profile."""
from copy import deepcopy
import json
import unittest

from postsca.value_bindings import control_descriptor
from postsca.wire_protocol import project_condition
from tests.test_operation_contract import ROOT


class ValueBindingTests(unittest.TestCase):
    def setUp(self):
        path = ROOT / "tests/fixtures/stage3-values/profiles/flow/1.json"
        self.profile = json.loads(path.read_bytes())
        self.scenario = self.profile["scenarios"][0]
        self.flow = next(c for c in self.scenario["conditions"] if c["parameters"]["relation"] == "derived_from")
        params = self.flow["parameters"]
        self.scenario["bindings"].append({"id": "actor", "kind": "principal", "description": "Trial driver role",
                                         "selector": {"kind": "role", "role": "actor.untrusted"}})
        self.scenario["conditions"].append({"id": "choose", "kind": "data_control", "support": self.flow["support"],
                                           "parameters": {"actor": "actor", "at": params["at"],
                                                          "subject": params["to"], "extent": "choose"}})

    def request(self):
        return project_condition(self.profile, self.scenario["id"], "choose", request_id="check",
                                 snapshot_id="snap", project_ref={"directory": ".", "package": ".", "tags": []})

    def test_only_one_supported_related_flow_projects_its_source(self):
        request = self.request()
        self.assertEqual(request["related_conditions"], [self.flow])
        self.assertEqual(control_descriptor(request)["extent"], "choose")
        self.assertIn(self.flow["parameters"]["from"], {b["id"] for b in request["bindings"]})
        other = deepcopy(self.flow)
        other["id"] = "another_flow"
        self.scenario["conditions"].append(other)
        ambiguous = self.request()
        self.assertEqual(ambiguous["related_conditions"], [self.flow, other])
        self.assertIsNone(control_descriptor(ambiguous))

    def test_hypothetical_origin_does_not_assert_writable_access(self):
        self.flow["support"] = {**self.flow["support"], "basis": "hypothesis"}
        request = self.request()
        self.assertEqual(request["related_conditions"], [self.flow])
        self.assertIsNone(control_descriptor(request))
