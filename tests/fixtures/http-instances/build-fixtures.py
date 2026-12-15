"""Regenerate synthetic multi-instance controls without changing shared modules."""
import json
from pathlib import Path

HERE = Path(__file__).resolve().parent
BASE = HERE.parent / "http-joint"


# Preserve the checked-in bytes on both Windows and Linux.
def write_fixture(path, text):
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text, encoding="utf-8", newline="\r\n")


def save(path, value):
    write_fixture(path, json.dumps(value, ensure_ascii=False, indent=2) + "\n")


for api in ("label", "pad"):
    for variant in ("ordinary", "mixed-arguments"):
        original = BASE / f"profiles/{api}-{variant}"
        profile = json.loads((original / "fixture/1.json").read_bytes())
        profile["profile_id"] = f"http-instances:{api}:{variant}"
        save(HERE / f"profiles/{api}-{variant}/fixture/1.json", profile)
        index = json.loads((original / "index.json").read_bytes())
        entry, = index["active"]
        entry["profile_id"] = profile["profile_id"]
        save(HERE / f"profiles/{api}-{variant}/index.json", index)

(HERE / "app").mkdir(exist_ok=True)
for name in ("go.mod", "go.sum"):
    (HERE / "app" / name).write_bytes((BASE / "app" / name).read_bytes())
(HERE / "input.cdx.json").write_bytes((BASE / "input.cdx.json").read_bytes())

# Specify verdicts independently of search completeness. A complete search
# can still leave control of a local argument unknown.
expectations = {
    "first_negative": {"instances": 2, "values": ["FALSE", "TRUE"], "complete": True, "verdict": "EXPLOITATION_POSSIBLE"},
    "multiple": {"instances": 3, "values": ["FALSE", "FALSE", "TRUE"], "complete": True, "verdict": "EXPLOITATION_POSSIBLE"},
    "wrapper": {"instances": 2, "values": ["FALSE", "TRUE"], "complete": True, "verdict": "EXPLOITATION_POSSIBLE"},
    "incompatible": {"instances": 2, "complete": True, "verdict": "EXCLUDED"},
    "no_calls": {"instances": 0, "complete": True, "verdict": "EXCLUDED"},
    "unknown_continuation": {"instances": 1, "complete": False, "verdict": "UNKNOWN"},
    "positive_unknown": {"instances": 1, "complete": False, "verdict": "EXPLOITATION_POSSIBLE"},
    "dead": {"instances": 0, "complete": True, "verdict": "EXCLUDED"},
    "unserved": {"instances": 0, "complete": True, "verdict": "EXCLUDED"},
    "two_objects": {"instances": 2, "complete": True, "verdict": "EXPLOITATION_POSSIBLE"},
    "routes": {"instances": 4, "complete": True, "verdict": "EXPLOITATION_POSSIBLE"},
    "local": {"instances": 2, "complete": True, "verdict": "UNKNOWN"},
}
default = "first_negative"
for mode in expectations:
    constraint = mode if mode != default else " && ".join("!" + tag for tag in expectations if tag != default)
    write_fixture(HERE / "app" / f"mode_{mode}.go",
                  f'//go:build {constraint}\n\npackage main\n\nconst mode = "{mode}"\n')
save(HERE / "expectations.json", expectations)
