"""Forward real JSON lines unchanged. Close the helper before the second reply."""
from hashlib import sha256
import json
import os
from pathlib import Path
import subprocess
import sys


def record(log, **fields):
    log.write(json.dumps(fields, ensure_ascii=False) + "\n")
    log.flush()


def main():
    with Path(os.environ["POSTSCA_TEST_EOF_JOURNAL"]).open("x", encoding="utf-8") as log:
        with subprocess.Popen(sys.argv[1:], stdin=subprocess.PIPE, stdout=subprocess.PIPE) as child:
            record(log, event="helper_started", argv=sys.argv[1:], pid=child.pid)
            try:
                for raw_request in sys.stdin.buffer:
                    request = json.loads(raw_request)
                    if child.stdin.closed or request.get("condition", {}).get("id") == "second_present":
                        if os.environ.get("POSTSCA_TEST_EDIT_GO_MOD"):
                            manifest = Path(os.environ["POSTSCA_TEST_EDIT_GO_MOD"])
                            assert manifest == Path.cwd() / "go.mod"
                            with manifest.open("ab") as handle:
                                handle.write(b"\n// changed after the snapshot opened\n")
                        if not child.stdin.closed:
                            child.stdin.close()
                        rc = child.wait(timeout=15)
                        record(log, event="helper_closed_before_response", request_id=request["request_id"],
                               snapshot_id=request["snapshot_id"], exit_code=rc,
                               manifest_edited=bool(os.environ.get("POSTSCA_TEST_EDIT_GO_MOD")))
                        return rc
                    child.stdin.write(raw_request)
                    child.stdin.flush()
                    response = child.stdout.readline()
                    if not response:
                        raise RuntimeError("Unexpected EOF before cutoff")
                    record(log, event="forwarded", response=json.loads(response),
                           response_sha256=sha256(response).hexdigest())
                    close_after = os.environ.get("POSTSCA_TEST_CLOSE_AFTER")
                    if close_after and close_after in (request.get("condition", {}).get("id"),
                                                       request.get("request_id")):
                        # The real response is already in hand. Terminate the real
                        # session before the planner can schedule its next branch.
                        child.stdin.close()
                        record(log, event="helper_closed_after_response", request_id=request["request_id"],
                               snapshot_id=request["snapshot_id"], exit_code=child.wait(timeout=15))
                    sys.stdout.buffer.write(response)
                    sys.stdout.buffer.flush()
            finally:
                if not child.stdin.closed:
                    child.stdin.close()
    return 0


if __name__ == "__main__":
    sys.exit(main())
