"""Evidence shared by independent functional tests must have an explicit common scope."""
from copy import deepcopy
import unittest

from postsca.engine import evaluate_cve, evaluate_logic, evaluate_scenario
from postsca.observed_candidates import observation_candidates


def fact(cid, kind, *, value="TRUE", **scope):
    return {"fact_id": cid, "condition_id": cid, "request_id": "request-" + cid,
            "snapshot_id": "s", "handler": "test", "value": value, "proof_ref": "/evidence/" + cid,
            "scope": {"kind":kind, **scope}}


def candidates(*entries):
    return observation_candidates({"snapshot_id":"s", "facts":list(entries)})


def decision(cid, *, run="r", digest="document", instance="i", **site_changes):
    site = {"binding":"check", "file":"f.go", "sha256":"source", "line":4, "column":5, **site_changes}
    return fact(cid, "decision", run_id=run, context_scope={"sha256":digest}, site=site,
                decision={"instance_id":instance, "principal":"reader", "resource":"book", "action":"read"})


class ObservedCandidateTests(unittest.TestCase):
    def test_exact_site_presence_and_build_invariant_include_native_decision(self):
        native = decision("access")
        site = native["scope"]["site"]
        presence = fact("seen","static_site",site=site)
        presence["handler"] = "operation.present"
        config = fact("receiver","receiver_state_if_reached",site=site)
        env = fact("build","build_configuration")
        separate = deepcopy(presence)
        separate.update(fact_id="other", condition_id="other")
        separate["scope"]["site"]["sha256"]="changed"
        foreign = deepcopy(env)
        foreign.update(snapshot_id="foreign", condition_id="foreign")
        frames = candidates(presence, native, config, separate, env, foreign)
        matched, = [f for f in frames if "access" in f["facts"]]
        self.assertEqual(set(matched["facts"]), {"access","seen","build"})
        self.assertEqual(matched["facts"]["seen"]["relation"],"typed_site_of_recorded_invocation")
        self.assertEqual(matched["joint_feasibility"],"UNKNOWN")

    def test_decisions_require_same_run_source_and_concrete_instance(self):
        for changed in ({"run":"other"}, {"digest":"other"}, {"instance":"other"}, {"column":6}, {"binding":"alias"}):
            with self.subTest(changed=changed):
                frames = candidates(decision("one"),decision("two",**changed))
                self.assertEqual(len(frames),2)
        frame, = candidates(decision("one"),decision("two"))
        self.assertEqual(set(frame["facts"]), {"one","two"})

    def test_pair_identity_includes_stream_and_object_in_raw_record(self):
        pair={"first":"1","second":"2","first_stream":"main","second_stream":"main",
              "first_objects":["a"],"second_objects":["a"]}
        def entry(name, **patch):
            return fact(name,"event_pair",run_id="r",trace_sha256="t",raw_sha256="raw",pair={**pair,**patch})
        self.assertEqual(len(candidates(entry("a"),entry("b"))),1)
        for patch in ({"second_stream":"other"},{"first_objects":["b"]},{"second":"3"}):
            self.assertEqual(len(candidates(entry("a"),entry("b",**patch))),2)

    def test_finite_observations_alone_cannot_prove_global_exclusion(self):
        obs = candidates(fact("validation", "finite_suite",value="FALSE",run_id="r",domain=["amber"]))
        scenario = {"id":"test", "logic":{"condition":"validation"}}
        result = evaluate_scenario(scenario,[],applicability="TRUE",observed_candidates=obs)
        self.assertEqual(result["observed_candidates"][0]["verdict"], "EXCLUDED")
        self.assertEqual(result["verdict"], "UNKNOWN")
        self.assertEqual(evaluate_cve([result],version_applicability="TRUE")["verdict"], "UNKNOWN")
        self.assertEqual(evaluate_cve([result],version_applicability="FALSE")["reason_code"], "version_not_affected")

    def test_missing_leaf_stays_unknown_and_independent_any_is_order_invariant(self):
        a,b = {"condition":"a"},{"condition":"b"}
        for order in ([a,b],[b,a]):
            self.assertEqual(evaluate_logic({"any":order},{"a":"TRUE"}),"TRUE")
        self.assertEqual(evaluate_logic({"not":b},{"a":"TRUE"}),"UNKNOWN")
