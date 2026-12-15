"""Protect the status/basis invariant on the actual joint-feasibility reply."""
import unittest

from postsca.analysis_protocol import ProtocolError
from postsca.go_runner import GoRunner
from postsca.wire_protocol import validate_response
from tests.test_operation_contract import GO, ROOT
from tests.test_wire_v2 import PROJECT, fixture


@unittest.skipUnless(GO, "Go is required to obtain the joint_feasibility response")
class UnsupportedResponseTests(unittest.TestCase):
    def test_only_unknown_accepts_unsupported_basis(self):
        runner = GoRunner(PROJECT, go=GO, cache=ROOT / ".postsca-cache")
        runner.build_helper()
        request = fixture("joint_feasibility", local=True)
        response = runner.check_request(request)
        self.assertEqual((response["status"], response["basis"]["code"]), ("UNKNOWN", "unsupported"))
        validate_response(response, request)
        for status in ("FALSE", "TRUE", "ERROR"):
            with self.subTest(status=status), self.assertRaisesRegex(ProtocolError, "status"):
                validate_response({**response, "status": status}, request)
