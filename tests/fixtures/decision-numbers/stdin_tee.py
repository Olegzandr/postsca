"""Capture the parent process's stdin and use that exact file as Go's stdin."""
from pathlib import Path
import subprocess
import sys


if __name__ == "__main__":
    path = Path(sys.argv[1])
    with path.open("x+b") as stream:
        stream.write(sys.stdin.buffer.read())
        stream.seek(0)
        result = subprocess.run(sys.argv[2:], stdin=stream)
    raise SystemExit(result.returncode)
