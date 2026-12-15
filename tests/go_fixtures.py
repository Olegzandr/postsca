"""Prepare synthetic Go modules for individual CLI tests."""
import os
from pathlib import Path
import subprocess


FIXTURES = Path(__file__).resolve().parent / "fixtures"


def load_local_module(go, app, cache):
    """Populate only this fixture's module in the same cache used by GoRunner."""
    env = dict(os.environ, GOENV="off", GOWORK="off", GOTOOLCHAIN="local",
               GOPROXY=(FIXTURES / "go-proxy").as_uri(), GONOPROXY="none", GONOSUMDB="example.org/*",
               GOMODCACHE=str(cache.resolve() / "mod"), GOFLAGS="-mod=readonly")
    subprocess.run([go, "-C", str(app), "mod", "download"], env=env, check=True, timeout=60)
