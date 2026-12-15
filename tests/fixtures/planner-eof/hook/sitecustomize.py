"""Install the transport cutoff only in the explicitly instrumented CLI subprocess."""
import os
from pathlib import Path
import subprocess
import sys


if os.environ.get("POSTSCA_TEST_EOF_JOURNAL"):
    _popen = subprocess.Popen

    def _forward_session(argv, *args, **kwargs):
        if isinstance(argv, list) and argv[1:2] == ["--session"]:
            proxy = Path(__file__).with_name("stdio_cutoff.py")
            argv = [sys.executable, "-I", str(proxy), *argv]
        return _popen(argv, *args, **kwargs)

    subprocess.Popen = _forward_session
