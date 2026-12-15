"""Numbers beyond libmpdec's exponent and Python's string-to-int limit."""
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest

from postsca.analysis_protocol import ProtocolError
from postsca.decision_json import dump_request
from postsca.wire_protocol import read_request, validate_request
from tests.test_decision_numbers import PROFILE, REQUEST, case_input, load_profile


class DecisionNumberLimits(unittest.TestCase):
    def test_equal_and_distinct_extreme_tokens_in_both_readers(self):
        cases = (
            ("1e1000000000000000001", "10e1000000000000000000", True),
            ("1e1000000000000000001", "2e1000000000000000001", False),
            ("-0e-1000000000000000001", "0.0", True),
            ("123" + "0" * 5000, "123e5000", True),
            ("100e-1999999999999999999", "1e-1999999999999999997", True),
        )
        for allowed, denied, overlap in cases:
            def edit(template):
                return case_input(template, "distinct-fractions").replace(
                    b"0.30000000000000001", denied.encode()).replace(b"0.3]", allowed.encode() + b"]")

            with self.subTest(allowed=allowed[:25], denied=denied), TemporaryDirectory() as tmp:
                _, selection = load_profile(Path(tmp), edit(PROFILE))
                if overlap:
                    self.assertIn("DECISION_OVERLAP", [e["code"] for e in selection["diagnostics"]])
                    with self.assertRaisesRegex(ProtocolError, "/decision_source/denied/0"):
                        validate_request(read_request(edit(REQUEST)))
                else:
                    self.assertEqual(selection["status"], "selected", selection)
                    request = read_request(edit(REQUEST))
                    validate_request(request)
                    self.assertEqual(read_request(dump_request(request)), request)

        # A long written exponent is still compact. Duplicate values inside
        # a single list must produce a schema diagnostic that can be printed.
        extreme = b"1e" + b"9" * 4301
        raw = case_input(REQUEST, "distinct-fractions").replace(b"0.3]", extreme + b"," + extreme + b"]")
        with self.assertRaises(ProtocolError):
            validate_request(read_request(raw))
