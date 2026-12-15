from unittest import TestCase

from postsca.manual_review import review_priority


def condition(name, *, stated=False):
    return {"id": name, "kind": "source_stated" if stated else "environment",
            "parameters": {"statement": "An external service supplies this value."} if stated else {},
            "manual_question": "Does the external service supply this value?" if stated else "Is " + name + " enabled?",
            "support": {"basis": "stated", "evidence": [{"source": "advisory", "locator": "fragment:1"}]}}


def example(expression, facts):
    definition = {"id": "scenario", "title": "Published condition", "effect": "proxy_bypass",
                  "conditions": [condition("observed"), condition("blocked"), condition("manual", stated=True)], "logic": expression}
    result = {"scenario_id": "scenario", "profile_pointer": "/scenarios/0", "verdict": "UNKNOWN", "reason": "pending",
              "invariant_evaluation": {"facts": {k: {"value": v, "proof_ref": "/proof/" + k} for k, v in facts.items()}}}
    row = {"profile": {"status": "selected"}, "applicability": {"value": "TRUE"}, "scenarios": [result],
           "cve_result": {"verdict": "UNKNOWN", "reason": "pending"}}
    return row, {"scenarios": [definition]}


class ManualReviewTests(TestCase):
    def test_scenario_question_is_guidance_even_when_package_membership_is_proven(self):
        row, profile = example({"condition": "observed"}, {"observed": "TRUE"})
        scenario, = profile["scenarios"]
        scenario["conditions"][0]["parameters"]["feature"] = "go.build.packages"
        scenario["manual_question"] = "Which application feature invokes the affected package in this build?"
        scenario["support"] = scenario["conditions"][0]["support"]
        review = review_priority(row, profile, 0)
        self.assertEqual(review["priority"], "normal")
        question, = review["questions"]
        self.assertEqual(question["question"], scenario["manual_question"])
        self.assertEqual(question["source_refs"], scenario["support"]["evidence"])
        self.assertEqual(question["profile_pointer"], "/scenarios/0/manual_question")

    def test_positive_signal_in_refuted_alternative_does_not_raise_priority(self):
        logic = {"any": [{"all": [{"condition": "observed"}, {"condition": "blocked"}]}, {"condition": "manual"}]}
        row, profile = example(logic, {"observed": "TRUE", "blocked": "FALSE"})
        review = review_priority(row, profile, 0)
        self.assertEqual(review["priority"], "normal")
        self.assertEqual(review["confirmed"], [])
        question, = review["questions"]
        self.assertEqual(question["condition_id"], "manual")
        self.assertEqual(question["question"], "Does the external service supply this value?")

    def test_negation_follows_polarity_and_cites_the_negative_observation(self):
        logic = {"all": [{"not": {"condition": "blocked"}}, {"condition": "manual"}]}
        row, profile = example(logic, {"blocked": "FALSE"})
        review = review_priority(row, profile, 0)
        self.assertEqual(review["priority"], "elevated")
        proof, = review["confirmed"]
        self.assertEqual((proof["condition_id"], proof["required_value"], proof["proof_ref"]), ("blocked", "FALSE", "/proof/blocked"))
        row["scenarios"][0]["fact_ledger"] = {"target_build": {"valid": False}}
        self.assertEqual(review_priority(row, profile, 0)["priority"], "normal")

    def test_version_alone_leaves_a_concrete_question_at_normal_priority(self):
        row, profile = example({"condition": "manual"}, {})
        review = review_priority(row, profile, 0)
        self.assertEqual(review["priority"], "normal")
        self.assertEqual(review["confirmed"], [])
        self.assertEqual(review["questions"][0]["source_refs"][0]["source"], "advisory")

    def test_package_presence_is_cited_without_raising_priority_in_either_frame(self):
        logic = {"any": [{"all": [{"condition": "observed"}, {"condition": "manual"}]},
                         {"condition": "blocked"}]}
        for frame in ("build", "candidate"):
            with self.subTest(frame=frame):
                row, profile = example(logic, {"observed": "TRUE"} if frame == "build" else {})
                profile["scenarios"][0]["conditions"][0]["parameters"]["feature"] = "go.build.packages"
                if frame == "candidate":
                    row["scenarios"][0]["candidates"] = [{"candidate_id": "c", "verdict": "UNKNOWN",
                        "facts": {"observed": {"value": "TRUE", "proof_ref": "/proof/package"}}}]
                review = review_priority(row, profile, 0)
                self.assertEqual(review["priority"], "normal")
                fact, = review["confirmed"]
                self.assertFalse(fact["supports_priority"])
                self.assertEqual(fact["proof_ref"], "/proof/observed" if frame == "build" else "/proof/package")
                self.assertTrue({"manual", "blocked"} <= {q["condition_id"] for q in review["questions"]})

    def test_package_and_typed_call_cite_the_fact_that_raises_priority(self):
        logic = {"all": [{"condition": key} for key in ("observed", "blocked", "manual")]}
        row, profile = example(logic, {"observed": "TRUE", "blocked": "TRUE"})
        package, call, _ = profile["scenarios"][0]["conditions"]
        package["parameters"]["feature"] = "go.build.packages"
        call.update(kind="operation", parameters={"subject": "entry", "state": "present"})
        review = review_priority(row, profile, 0)
        self.assertEqual(review["priority"], "elevated")
        self.assertEqual({c["proof_ref"]: c["supports_priority"] for c in review["confirmed"]},
                         {"/proof/observed": False, "/proof/blocked": True})
        self.assertEqual([q["condition_id"] for q in review["questions"]], ["manual"])

    def test_independent_or_branches_keep_separate_scopes_and_questions(self):
        logic = {"any": [{"all": [{"condition": "observed"}, {"condition": "manual"}]},
                         {"all": [{"condition": "blocked"}, {"condition": "manual"}]}]}
        row, profile = example(logic, {})
        row["scenarios"][0]["candidates"] = [
            {"candidate_id": name, "verdict": "UNKNOWN", "facts": {name: {"value": "TRUE", "evidence": [name]}}}
            for name in ("observed", "blocked")]
        review = review_priority(row, profile, 0)
        self.assertEqual(review["priority"], "elevated")
        self.assertEqual([(c["logic_pointer"], c["scope_ref"]) for c in review["confirmed"]],
                         [(f"/scenarios/0/logic/any/{i}/all/0", f"/analysis/findings/0/scenarios/0/candidates/{i}")
                          for i in range(2)])
        self.assertEqual([(q["logic_pointer"], q["scope_ref"]) for q in review["questions"]],
                         [(f"/scenarios/0/logic/any/{i}/all/1", f"/analysis/findings/0/scenarios/0/candidates/{i}")
                          for i in range(2)])
        self.assertEqual(row["cve_result"]["verdict"], "UNKNOWN")

    def test_technical_error_is_shown_even_when_version_is_unknown(self):
        row = {"profile": {"status": "selected"}, "scenarios": [], "applicability": {"value": "UNKNOWN"},
               "cve_result": {"verdict": "UNKNOWN", "reason_code": "technical_error", "reason": "Go not found"}}
        review = review_priority(row, None, 2)
        self.assertEqual(review["priority"], "normal")
        self.assertEqual(review["questions"][0]["reason"], "Go not found")
        self.assertEqual(review["questions"][0]["proof_ref"], "/analysis/findings/2/cve_result")
