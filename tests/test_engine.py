import copy
import itertools
import unittest

from postsca.engine import (
    EXCLUDED, EXPLOITATION_POSSIBLE, FALSE, TRUE, UNKNOWN,
    evaluate_cve, evaluate_logic, evaluate_scenario,
)


class LogicTests(unittest.TestCase):
    def test_strong_kleene_truth_tables(self):
        values = (TRUE, FALSE, UNKNOWN)
        all_expected = (
            (TRUE, FALSE, UNKNOWN),
            (FALSE, FALSE, FALSE),
            (UNKNOWN, FALSE, UNKNOWN),
        )
        any_expected = (
            (TRUE, TRUE, TRUE),
            (TRUE, FALSE, UNKNOWN),
            (TRUE, UNKNOWN, UNKNOWN),
        )
        for i, left in enumerate(values):
            for j, right in enumerate(values):
                for operator, table in (("all", all_expected), ("any", any_expected)):
                    with self.subTest(operator=operator, left=left, right=right):
                        expression = {operator: [{"condition": "a"}, {"condition": "b"}]}
                        self.assertEqual(evaluate_logic(expression, {"a": left, "b": right}), table[i][j])
        for value, expected in ((TRUE, FALSE), (FALSE, TRUE), (UNKNOWN, UNKNOWN)):
            with self.subTest(negated=value):
                self.assertEqual(evaluate_logic({"not": {"condition": "a"}}, {"a": value}), expected)

    def test_missing_unsupported_or_malformed_facts_do_not_become_false(self):
        expression = {"not": {"condition": "missing"}}
        for facts in ({}, {"missing": "unsupported"}, {"missing": False},
                      {"missing": {"value": UNKNOWN, "diagnostics": [{"code": "unsupported"}]}},
                      {"missing": {"value": [TRUE, FALSE]}}):
            with self.subTest(facts=facts):
                self.assertEqual(evaluate_logic(expression, facts), UNKNOWN)
        for expression in ({"all": []}, {"any": []}, {"unsupported": []}, {},
                           {"condition": "a", "not": {"condition": "a"}}):
            self.assertEqual(evaluate_logic(expression, {"a": TRUE}), UNKNOWN)

    def test_nested_alternative_needs_only_its_common_and_selected_facts(self):
        expression = {"all": [
            {"condition": "common"},
            {"any": [{"condition": "unavailable"}, {"not": {"condition": "blocked"}}]},
        ]}
        facts = {"common": {"value": TRUE, "evidence": ["call:1"]}, "blocked": FALSE}
        self.assertEqual(evaluate_logic(expression, facts), TRUE)
        facts["common"] = FALSE
        self.assertEqual(evaluate_logic(expression, facts), FALSE)


class VerdictTests(unittest.TestCase):
    @staticmethod
    def scenario(expression=None):
        return {"id": "scenario", "logic": expression or {"condition": "a"}}

    @staticmethod
    def candidate(value=TRUE, applicability=TRUE, joint=TRUE, identifier="call-1"):
        return {"candidate_id": identifier, "facts": {"a": {"value": value}},
                "applicability": applicability, "joint_feasibility": joint}

    def test_positive_requires_logic_applicability_and_joint_confirmation(self):
        for logic, applicability, joint in itertools.product((TRUE, FALSE, UNKNOWN), repeat=3):
            with self.subTest(logic=logic, applicability=applicability, joint=joint):
                result = evaluate_scenario(self.scenario(), [self.candidate(logic, applicability, joint)],
                                           search_complete=True, states_complete=True)
                expected = (EXCLUDED if FALSE in (logic, applicability, joint) else
                            EXPLOITATION_POSSIBLE if (logic, applicability, joint) == (TRUE, TRUE, TRUE)
                            else UNKNOWN)
                self.assertEqual(result["verdict"], expected)
                self.assertEqual(result["candidates"][0]["logic"], logic)

    def test_facts_from_different_calls_arguments_or_states_are_not_combined(self):
        scenario = self.scenario({"all": [{"condition": "a"}, {"condition": "b"}]})
        for difference in ("call", "argument", "execution_variant"):
            with self.subTest(difference=difference):
                first = self.candidate(identifier="first")
                second = self.candidate(identifier="second")
                first["facts"] = {"a": TRUE, "b": FALSE}
                second["facts"] = {"a": FALSE, "b": TRUE}
                first["bindings"] = {difference: "one"}
                second["bindings"] = {difference: "two"}
                result = evaluate_scenario(scenario, [first, second])
                self.assertEqual(result["verdict"], UNKNOWN)
                self.assertEqual([item["verdict"] for item in result["candidates"]], [EXCLUDED, EXCLUDED])
                complete = evaluate_scenario(scenario, [first, second], search_complete=True, states_complete=True)
                self.assertEqual(complete["verdict"], EXCLUDED)
                cve = evaluate_cve([complete], version_applicability=TRUE, profile_complete=False)
                self.assertEqual(cve["verdict"], EXCLUDED)

    def test_domain_projection_requires_its_own_joint_receipt(self):
        scenario = {**self.scenario(), "conditions": [{"id": "a", "kind": "domain_property"}]}
        candidate = {**self.candidate(), "joint_request_id": "joint-1"}
        candidate["facts"]["a"]["fact_id"] = "snapshot/input"
        for request, fact, status, expected in (
            ("joint-1", "snapshot/input", TRUE, EXPLOITATION_POSSIBLE),
            ("joint-2", "snapshot/input", TRUE, UNKNOWN),
            ("joint-1", "snapshot/other-input", TRUE, UNKNOWN),
            ("joint-1", "snapshot/input", UNKNOWN, UNKNOWN),
        ):
            receipt = {"request_id": request, "fact_ids": [fact], "value": status}
            result = evaluate_scenario(scenario, [candidate], joint_observations=[receipt])
            self.assertEqual(result["verdict"], expected)

    def test_fact_with_another_candidate_id_cannot_confirm_this_candidate(self):
        candidate = self.candidate()
        candidate["facts"]["a"]["candidate_id"] = "another-call"
        result = evaluate_scenario(self.scenario(), [candidate])
        self.assertEqual(result["verdict"], UNKNOWN)
        self.assertEqual(result["candidates"][0]["logic"], UNKNOWN)
        self.assertEqual(result["candidates"][0]["facts"], candidate["facts"])

    def test_exclusion_reasons_do_not_conflate_logic_and_state_feasibility(self):
        for logic, joint, reason in ((FALSE, UNKNOWN, "logic_false"), (TRUE, FALSE, "joint_infeasible")):
            with self.subTest(reason=reason):
                result = evaluate_scenario(self.scenario(), [self.candidate(logic, joint=joint)])
                candidate, = result["candidates"]
                self.assertEqual(candidate["verdict"], EXCLUDED)
                self.assertEqual(candidate["reason_code"], reason)
                self.assertEqual(candidate["logic"], logic)
                self.assertEqual(result["verdict"], UNKNOWN)
                if logic == FALSE:
                    self.assertEqual(result["exclusion_gaps"][0]["conditions"], ["a"])
                    self.assertEqual(result["exclusion_gaps"][0]["candidate_id"], candidate["candidate_id"])

    def test_no_candidates_or_partial_state_search_does_not_prove_exclusion(self):
        for candidates in ([], [self.candidate(FALSE)]):
            for search_complete, states_complete in ((False, False), (True, False), (False, True)):
                with self.subTest(candidates=candidates, search=search_complete, states=states_complete):
                    result = evaluate_scenario(self.scenario(), candidates,
                                               search_complete=search_complete, states_complete=states_complete)
                    self.assertEqual(result["verdict"], UNKNOWN)
            complete = evaluate_scenario(self.scenario(), candidates, search_complete=True, states_complete=True)
            self.assertEqual(complete["verdict"], EXCLUDED if candidates else UNKNOWN)
        declared = evaluate_scenario(self.scenario(), [], search_complete="complete", states_complete=1)
        self.assertEqual(declared["verdict"], UNKNOWN)

    def test_empty_enumeration_needs_a_formula_specific_absence_fact(self):
        called, other = {"condition": "called"}, {"condition": "other"}
        absent = {"called": {"value": FALSE, "proof_ref": "/enumeration"}}
        for expression, expected in ((called, EXCLUDED), ({"not": called}, UNKNOWN),
                                     ({"any": [called, other]}, UNKNOWN)):
            row = evaluate_scenario(self.scenario(expression), [], search_complete=True,
                                    states_complete=True, invariant_facts=absent)
            self.assertEqual(row["verdict"], expected)

    def test_candidate_reassessment_discards_decisive_and_unresolved_fields(self):
        initial = evaluate_scenario(self.scenario(), [self.candidate(FALSE)])["candidates"][0]
        self.assertEqual(initial["decisive_conditions"], ["a"])
        initial["facts"]["a"]["value"] = UNKNOWN
        revised = evaluate_scenario(self.scenario(), [initial])["candidates"][0]
        self.assertNotIn("decisive_conditions", revised)
        self.assertEqual(revised["unresolved"]["conditions"], ["a"])
        revised["facts"]["a"]["value"] = TRUE
        self.assertNotIn("unresolved", evaluate_scenario(self.scenario(), [revised])["candidates"][0])

    def test_proven_global_non_applicability_excludes_scenario(self):
        result = evaluate_scenario(self.scenario(), [self.candidate()], applicability=FALSE)
        self.assertEqual(result["verdict"], EXCLUDED)
        self.assertEqual(result["candidates"][0]["applicability"], FALSE)
        self.assertEqual(result["candidates"][0]["reason_code"], "not_applicable")

    def test_invariants_disprove_only_a_logically_false_expression(self):
        a, b = {"condition": "a"}, {"condition": "b"}
        proofs = {"a": {"value": FALSE, "proof_ref": "/evidence/a"}}
        cases = (
            ({"all": [a, b]}, EXCLUDED, ["a"], []),
            ({"any": [a, b]}, UNKNOWN, [], ["b"]),
            ({"not": {"not": a}}, EXCLUDED, ["a"], []),
            ({"not": a}, UNKNOWN, [], []),
        )
        for expression, expected, decisive, missing in cases:
            with self.subTest(expression=expression):
                row = evaluate_scenario(self.scenario(expression), [], invariant_facts=proofs)
                self.assertEqual(row["verdict"], expected)
                self.assertEqual(row["invariant_evaluation"]["decisive_conditions"], decisive)
                self.assertEqual(row["invariant_evaluation"]["missing_conditions"], missing)
                self.assertFalse(row["search_complete"] or row["states_complete"])
        proofs["b"] = {"value": FALSE, "proof_ref": "/evidence/b"}
        row = evaluate_scenario(self.scenario({"any": [a, b]}), [], invariant_facts=proofs)
        self.assertEqual(row["verdict"], EXCLUDED)
        self.assertEqual(row["invariant_evaluation"]["decisive_conditions"], ["a", "b"])
        proofs["b"]["value"] = TRUE
        row = evaluate_scenario(self.scenario({"not": {"any": [a, b]}}), [], invariant_facts=proofs)
        self.assertEqual(row["verdict"], EXCLUDED)
        self.assertEqual(row["invariant_evaluation"]["decisive_conditions"], ["b"])

    def test_unsubstantiated_or_contradictory_invariant_is_not_an_exclusion(self):
        local = self.candidate(FALSE)
        for facts in ({"a": FALSE}, {"a": {"value": FALSE}}, {"a": {"value": FALSE, "proof_ref": " "}}):
            self.assertEqual(evaluate_scenario(self.scenario(), [local], invariant_facts=facts)["verdict"], UNKNOWN)
        row = evaluate_scenario(self.scenario(), [self.candidate()],
                                invariant_facts={"a": {"value": FALSE, "proof_ref": "/evidence/a"}})
        self.assertEqual((row["verdict"], row["reason_code"]), (UNKNOWN, "conflicting_evidence"))

    def test_independent_positive_survives_an_unresolved_alternative(self):
        uncertain = self.candidate(joint=UNKNOWN, identifier="uncertain")
        uncertain["facts"]["a"]["diagnostics"] = [{"code": "inconclusive"}]
        confirmed = self.candidate(identifier="confirmed")
        confirmed["bindings"] = {"call": "main.go:15", "argument": "main.go:15:arg0"}
        confirmed["execution_constraints"] = [{"name": "branch", "value": "one"}]
        confirmed["evidence"] = ["case:confirmed"]
        original = copy.deepcopy([uncertain, confirmed])
        result = evaluate_scenario(self.scenario(), [uncertain, confirmed])
        self.assertEqual(result["verdict"], EXPLOITATION_POSSIBLE)
        self.assertEqual(result["witnesses"], [1])
        for field in ("facts", "bindings", "execution_constraints", "evidence"):
            self.assertEqual(result["candidates"][1][field], confirmed[field])
        self.assertEqual([uncertain, confirmed], original)
        result["candidates"][1]["facts"]["a"]["value"] = FALSE
        self.assertEqual(confirmed["facts"]["a"]["value"], TRUE)

    def test_hypothesis_unknown_preserves_independent_grounds_and_its_pointer(self):
        # The mapping layer has already withheld an observed result whose role
        # in the profile is only hypothetical. The engine must use value, keep
        # its provenance and retain independent sufficient or excluding facts.
        hypothesis = {
            "value": UNKNOWN,
            "analyzer_observation": {"status": TRUE, "evidence": ["observation:1"]},
            "diagnostics": [{"code": "hypothesis_support",
                             "pointer": "/scenarios/0/conditions/1/support/basis",
                             "message": "This condition is not established by the profile sources"}],
        }
        cases = (
            ({"any": [{"condition": "a"}, {"condition": "hypothesis"}]},
             TRUE, TRUE, TRUE, EXPLOITATION_POSSIBLE, EXPLOITATION_POSSIBLE),
            ({"all": [{"condition": "a"}, {"condition": "hypothesis"}]},
             FALSE, UNKNOWN, FALSE, EXCLUDED, EXCLUDED),
            ({"all": [{"condition": "a"}, {"condition": "hypothesis"}]},
             TRUE, TRUE, UNKNOWN, UNKNOWN, UNKNOWN),
            ({"not": {"condition": "hypothesis"}},
             TRUE, TRUE, UNKNOWN, UNKNOWN, UNKNOWN),
        )
        for expression, established, joint, logic, scenario_verdict, cve_verdict in cases:
            with self.subTest(expression=expression, established=established):
                candidate = self.candidate(established, joint=joint)
                candidate["facts"]["hypothesis"] = copy.deepcopy(hypothesis)
                before = copy.deepcopy(candidate)
                result = evaluate_scenario(self.scenario(expression), [candidate],
                                           search_complete=True, states_complete=True)
                self.assertEqual(result["candidates"][0]["logic"], logic)
                self.assertEqual(result["verdict"], scenario_verdict)
                self.assertEqual(result["candidates"][0]["facts"]["hypothesis"], hypothesis)
                self.assertEqual(candidate, before)
                cve = evaluate_cve([result], version_applicability=TRUE, profile_complete=False)
                self.assertEqual(cve["verdict"], cve_verdict)

    def test_independent_version_exclusion_survives_a_hypothetical_condition(self):
        candidate = self.candidate(UNKNOWN, joint=UNKNOWN)
        diagnostic = {"code": "hypothesis_support",
                      "pointer": "/scenarios/0/conditions/0/support/basis",
                      "message": "The condition remains a hypothesis"}
        candidate["facts"]["a"]["diagnostics"] = [diagnostic]
        scenario = evaluate_scenario(self.scenario(), [candidate])
        self.assertEqual(scenario["verdict"], UNKNOWN)
        for version, expected in ((FALSE, EXCLUDED), (TRUE, UNKNOWN), (UNKNOWN, UNKNOWN)):
            with self.subTest(version_applicability=version):
                result = evaluate_cve([scenario], version_applicability=version, profile_complete=False)
                self.assertEqual(result["verdict"], expected)
                self.assertEqual(result["scenarios"][0]["verdict"], UNKNOWN)
                self.assertEqual(result["scenarios"][0]["candidates"][0]["facts"]["a"]["diagnostics"],
                                 [diagnostic])
                if version == FALSE:
                    self.assertEqual(result["reason_code"], "version_not_affected")

    def test_scenario_hypothesis_preserves_joint_proof_without_confirming_the_effect(self):
        scenario = {**self.scenario(), "support": {"basis": "hypothesis"}}
        confirmed = {**self.candidate(), "case_refs": ["case/0", "case/1"],
                     "joint_request_id": "joint/0", "evidence": [{"line": 7}]}
        excluded = self.candidate(joint=FALSE, identifier="other")
        original = copy.deepcopy(confirmed)
        result = evaluate_scenario(scenario, [confirmed, excluded], scenario_pointer="/scenarios/3")
        self.assertEqual((result["verdict"], result["reason_code"]), (UNKNOWN, "scenario_hypothesis"))
        self.assertEqual(result["diagnostics"][0]["pointer"], "/scenarios/3/support/basis")
        self.assertNotIn("witnesses", result)
        observed, incompatible = result["candidates"]
        self.assertEqual((observed["verdict"], observed["logic"], observed["joint_feasibility"]),
                         (UNKNOWN, TRUE, TRUE))
        for key, value in original.items():
            self.assertEqual(observed[key], value)
        self.assertEqual(confirmed, original)
        self.assertEqual((incompatible["verdict"], incompatible["reason_code"]), (EXCLUDED, "joint_infeasible"))
        stated = evaluate_scenario({**scenario, "support": {"basis": "stated"}}, [confirmed])
        self.assertEqual(evaluate_cve([result], version_applicability=TRUE)["verdict"], UNKNOWN)
        for scenarios in ([result, stated], [stated, result]):
            self.assertEqual(evaluate_cve(scenarios, version_applicability=TRUE)["verdict"], EXPLOITATION_POSSIBLE)

    def test_version_exclusion_is_independent_of_scenario_hypothesis(self):
        scenario = {**self.scenario(), "support": {"basis": "hypothesis"}}
        result = evaluate_scenario(scenario, [self.candidate()], applicability=FALSE,
                                   scenario_pointer="/scenarios/1")
        self.assertEqual((result["verdict"], result["reason_code"]), (EXCLUDED, "scenario_not_applicable"))
        outcome = evaluate_cve([result], version_applicability=FALSE)
        self.assertEqual((outcome["verdict"], outcome["reason_code"]), (EXCLUDED, "version_not_affected"))

    def test_version_and_verdicts_of_active_scenarios_determine_cve_result(self):
        positive = evaluate_scenario(self.scenario(), [self.candidate()])
        excluded = evaluate_scenario(self.scenario(), [self.candidate(FALSE)],
                                     search_complete=True, states_complete=True)
        unknown = evaluate_scenario(self.scenario(), [self.candidate(UNKNOWN)])
        cases = (
            ([positive], TRUE, False, EXPLOITATION_POSSIBLE),
            ([unknown, positive], TRUE, False, EXPLOITATION_POSSIBLE),
            ([positive], UNKNOWN, True, UNKNOWN),
            ([excluded], TRUE, False, EXCLUDED),
            ([excluded], TRUE, True, EXCLUDED),
            ([excluded, unknown], TRUE, True, UNKNOWN),
            ([excluded], UNKNOWN, True, EXCLUDED),
            ([], TRUE, True, UNKNOWN),
            ([], FALSE, False, EXCLUDED),
            ([unknown], FALSE, False, EXCLUDED),
        )
        for scenarios, applicability, complete, expected in cases:
            with self.subTest(scenarios=scenarios, applicability=applicability, complete=complete):
                before = copy.deepcopy(scenarios)
                result = evaluate_cve(scenarios, version_applicability=applicability, profile_complete=complete)
                self.assertEqual(result["verdict"], expected)
                self.assertEqual(result["scenarios"], before)
                self.assertEqual(scenarios, before)
                if applicability == FALSE:
                    self.assertEqual(result["reason_code"], "version_not_affected")

    def test_every_expected_scenario_needs_one_exclusion(self):
        excluded = {"scenario_id": "a", "verdict": EXCLUDED}
        other = {"scenario_id": "b", "verdict": EXCLUDED}
        cases = [([excluded, other], EXCLUDED), ([excluded], UNKNOWN),
                 ([excluded, excluded], UNKNOWN), ([excluded, other, other], UNKNOWN),
                 ([other, {**excluded, "scenario_id": "unknown"}], UNKNOWN),
                 ([{"scenario_id": "unknown", "verdict": EXPLOITATION_POSSIBLE}], UNKNOWN)]
        for rows, expected in cases:
            with self.subTest(rows=rows):
                result = evaluate_cve(rows, version_applicability=TRUE, expected_scenario_ids=["a", "b"])
                self.assertEqual(result["verdict"], expected)
                self.assertEqual(result["scope"], "active_profile")

    def test_version_uncertainty_does_not_revoke_an_independent_complete_exclusion(self):
        scenario = evaluate_scenario(self.scenario(), [], applicability=UNKNOWN,
                                     invariant_facts={"a": {"value": FALSE, "proof_ref": "/evidence/a"}})
        result = evaluate_cve([scenario], version_applicability=UNKNOWN, expected_scenario_ids=["scenario"])
        self.assertEqual((result["verdict"], result["reason_code"]), (EXCLUDED, "active_profile_exclusion"))
