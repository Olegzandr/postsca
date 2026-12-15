import json
from pathlib import Path
import unittest

from postsca.external_inputs import target_observations, validate_context, validate_trace


FIXTURES = Path(__file__).resolve().parent / "fixtures/external-inputs"


def sample(kind):
    return json.loads((FIXTURES / f"{kind}.json").read_bytes())


class ExternalInputTests(unittest.TestCase):
    def test_context_identifies_target_snapshot_and_value_source(self):
        context = sample("context")
        self.assertEqual(validate_context(context), [])
        identity = {key: context[key] for key in ("target_id", "build_id", "configuration_id", "snapshot_id")}
        selected = target_observations(context, **identity)
        self.assertEqual([r["id"] for r in selected], ["configured-workers", "linked-host-image"])
        for key in identity:
            with self.subTest(key=key):
                self.assertEqual(target_observations(context, **{**identity, key: "foreign"}), [])
        del context["values"][2]["provenance"]["target_link"]
        self.assertEqual([r["id"] for r in target_observations(context, **identity)], ["configured-workers"])

    def test_stale_host_link_identifies_the_offending_field(self):
        context = sample("context")
        context["values"][2]["provenance"]["target_link"]["snapshot_id"] = "other"
        self.assertEqual([(e["code"], e["pointer"]) for e in validate_context(context)],
                         [("TARGET_MISMATCH", "/values/2/provenance/target_link/snapshot_id")])

    def test_incomplete_trace_preserves_absence_as_unobserved(self):
        trace = sample("trace")
        self.assertEqual(validate_trace(trace), [])
        self.assertNotIn("save", [event["kind"] for event in trace["events"]])
        self.assertEqual(trace["coverage"][0]["completeness"], "partial")
        # No observations at all are also valid with no asserted scope.
        trace.update(events=[], objects=[], order=[], coverage=[])
        self.assertEqual(validate_trace(trace), [])

    def test_instance_references_and_order_are_local_to_this_run(self):
        trace = sample("trace")
        trace["events"][0]["objects"].append("missing")
        trace["order"].append({"before": "e2", "after": "missing"})
        trace["events"].append(trace["events"][0].copy())
        errors = {(e["code"], e["pointer"]) for e in validate_trace(trace)}
        self.assertIn(("DUPLICATE_ID", "/events/2/id"), errors)
        self.assertIn(("UNKNOWN_REFERENCE", "/events/0/objects/1"), errors)
        self.assertIn(("UNKNOWN_REFERENCE", "/order/1/after"), errors)

    def test_stream_and_order_bound_the_observation(self):
        trace = sample("trace")
        trace["order"].clear()
        self.assertIn("WINDOW_ORDER", {e["code"] for e in validate_trace(trace)})
        trace["order"].extend([{"before": "e1", "after": "e2"}, {"before": "e2", "after": "e1"}])
        self.assertIn("ORDER_CYCLE", {e["code"] for e in validate_trace(trace)})
        trace["events"][1]["stream"] = "worker-2"
        trace["streams"].append("worker-2")
        self.assertIn("WINDOW_STREAM", {e["code"] for e in validate_trace(trace)})

    def test_array_order_does_not_establish_temporal_order(self):
        trace = sample("trace")
        trace["events"].reverse()
        self.assertEqual(validate_trace(trace), [])
        trace["coverage"][0].update(completeness="complete", window={"kind": "whole_run"})
        trace["order"].clear()
        self.assertEqual(validate_trace(trace), [])


if __name__ == "__main__":
    unittest.main()
