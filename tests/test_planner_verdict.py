"""A shared parse does not establish a shared execution path."""
import json
from copy import deepcopy
from pathlib import Path
import unittest
from unittest.mock import Mock, patch

from postsca.engine import evaluate_cve
from postsca.go_runner import GoCheckError, GoError
from postsca.planner import check_scenario


PROFILE = Path(__file__).parent / "fixtures/snapshot-planner/profiles/presence/1.json"


class PlannerVerdictTests(unittest.TestCase):
    def setUp(self):
        self.profile = json.loads(PROFILE.read_bytes())
        self.session = Mock(snapshot_id="test-snapshot", source_review=None, context_info=None,
                            executable_scope_supported=False, executable_operations_supported=False,
                            project_ref={"directory": ".", "package": ".", "tags": []},
                            capabilities=[{"handler_id": "operation.present", "kind": "operation", "state": "present",
                                           "binding": {"symbol": {"form": "go_function"}}}])
        self.session.check_request.side_effect = self.present

    @staticmethod
    def present(request):
        condition_id = request["condition"]["id"]
        return {**{k: request[k] for k in ("protocol_version", "request_id", "snapshot_id")}, "status": "TRUE",
                "basis": {"code": "typed_call_present", "reason": "Typed direct call at the selected site",
                          "evidence": [{"file": "main.go", "line": 4 if condition_id == "first_present" else 7,
                                        "column": 8, "sha256": "0" * 64, "function": "main.main",
                                        "detail": "Synthetic call site"}]}}

    def check(self):
        return check_scenario(self.profile, 0, 0, {"path": str(PROFILE)}, "TRUE", self.session)

    def test_two_positive_sites_in_one_snapshot_are_not_a_joint_witness(self):
        scenario = self.check()
        self.assertEqual([r["value"] for r in scenario["condition_results"]], ["TRUE", "TRUE"])
        self.assertEqual([set(c["facts"]) for c in scenario["candidates"]], [{"first_present"}, {"second_present"}])
        self.assertEqual([c["joint_feasibility"] for c in scenario["candidates"]], ["UNKNOWN", "UNKNOWN"])
        self.assertEqual(scenario["verdict"], "UNKNOWN")
        self.assertEqual(evaluate_cve([scenario], version_applicability="TRUE", profile_complete=True)["verdict"],
                         "UNKNOWN")

    def test_existing_typed_site_is_kept_alongside_distinct_linked_site(self):
        self.session.runner.commands = [self.session.record]
        original = self.present({"protocol_version": "2.0.0", "request_id": "first", "snapshot_id": "test-snapshot",
                                 "condition": {"id": "first_present"}})["basis"]["evidence"][0]
        other = {**original, "line": 12, "function": "demo.other"}
        with patch("postsca.planner.linked_present_sites", side_effect=[[original, other], []]):
            scenario = self.check()
        row = scenario["condition_results"][0]
        self.assertEqual(row["basis"]["evidence"], [original, other])
        self.assertEqual(row["analyzer_response"]["basis"]["evidence"], [original])
        self.assertEqual(scenario["verdict"], "UNKNOWN")

    def test_unhashed_site_is_preserved_and_cannot_join_another_response(self):
        condition = self.profile["scenarios"][0]["conditions"][1]
        condition["parameters"]["subject"] = "first"
        for digest_on_second in (False, True):
            with self.subTest(digest_on_second=digest_on_second):
                def observed(request):
                    response = self.present(request)
                    location, = response["basis"]["evidence"]
                    location["line"] = 4
                    if not digest_on_second or request["condition"]["id"] == "first_present":
                        del location["sha256"]
                    return response

                self.session.check_request.side_effect = observed
                scenario = self.check()
                first, second = scenario["condition_results"]
                self.assertEqual((first["value"], second["value"]), ("TRUE", "TRUE"))
                self.assertNotIn("sha256", first["basis"]["evidence"][0])
                self.assertEqual("sha256" in second["basis"]["evidence"][0], digest_on_second)
                self.assertEqual([set(c["facts"]) for c in scenario["candidates"]],
                                 [{"first_present"}, {"second_present"}])

    def test_hypothesis_keeps_observation_but_cannot_anchor_a_candidate(self):
        self.profile["scenarios"][0]["conditions"][1]["support"]["basis"] = "hypothesis"
        scenario = self.check()
        second = scenario["condition_results"][1]
        self.assertEqual((second["status"], second["value"]), ("TRUE", "UNKNOWN"))
        self.assertEqual(second["diagnostics"][0]["pointer"], second["profile_pointer"] + "/support/basis")
        self.assertEqual(len(scenario["candidates"]), 1)

    def test_missing_capability_yields_correlated_unknown_without_execution(self):
        self.session.capabilities = []
        scenario = self.check()
        self.session.check_request.assert_not_called()
        results = scenario["condition_results"]
        self.assertEqual(len({r["request_id"] for r in results}), 2)
        for result in results:
            self.assertEqual(result["snapshot_id"], self.session.snapshot_id)
            self.assertIsNone(result["selected_handler"])
            self.assertEqual((result["status"], result["basis"]["code"]), ("UNKNOWN", "unsupported"))

    def test_later_unissued_condition_is_distinguished_from_interrupted_exchange(self):
        conditions = self.profile["scenarios"][0]["conditions"]
        third = dict(deepcopy(conditions[0]), id="third_check")
        conditions.append(third)
        state = {}

        def stop_on_second(request):
            if request["condition"]["id"] == "first_present":
                return self.present(request)
            raise GoError("EOF during second exchange")

        self.session.check_request.side_effect = stop_on_second
        with self.assertRaisesRegex(GoError, "EOF"):
            check_scenario(self.profile, 0, 0, {"path": str(PROFILE)}, "TRUE", self.session, state=state)
        observed, interrupted, not_started = state["condition_results"]
        self.assertEqual((observed["completion"], observed["value"]), ("completed", "TRUE"))
        self.assertEqual((interrupted["completion"], interrupted["basis"]["code"]), ("interrupted", "check_interrupted"))
        self.assertEqual((not_started["value"], not_started["basis"]["code"]), ("UNKNOWN", "check_not_started"))
        self.assertEqual(self.session.check_request.call_count, 2)

    def test_correlated_helper_error_retains_its_basis_in_the_report(self):
        def return_error(request):
            header = {key: request[key] for key in ("protocol_version", "request_id", "snapshot_id")}
            raise GoCheckError({**header, "status": "ERROR", "basis": {
                "code": "package_load_error", "reason": "Controlled error", "evidence": []}})

        state = {}
        self.session.check_request.side_effect = return_error
        with self.assertRaisesRegex(GoCheckError, "Controlled error"):
            check_scenario(self.profile, 0, 0, {"path": str(PROFILE)}, "TRUE", self.session, state=state)
        observed, later = state["condition_results"]
        self.assertEqual((observed["status"], observed["value"], observed["completion"]),
                         ("ERROR", "UNKNOWN", "completed"))
        self.assertEqual(observed["basis"]["code"], "package_load_error")
        self.assertEqual(later["completion"], "not_started")
