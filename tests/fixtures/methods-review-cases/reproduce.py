"""Repeat the method checks with an installed Go SDK and a postsca checkout."""
import argparse
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys


CASES = {
    "alias": {"alias_present": {"TRUE"}, "canonical_present": {"TRUE"}},
    "range": {"mark_present": {"TRUE"}, "iterate_present": {"TRUE", "UNKNOWN"}},
    "read-only-method": {"mark_present": {"TRUE"}, "iterate_present": {"FALSE"}},
}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--repo", type=Path, required=True, help="directory containing postsca/")
    parser.add_argument("--out", type=Path, required=True, help="directory for new JSON reports")
    parser.add_argument("--go", default=os.environ.get("POSTSCA_GO", "go"))
    args = parser.parse_args()
    repo, out = args.repo.resolve(), args.out.resolve()
    sdk = shutil.which(args.go)
    if not sdk:
        parser.error("Go not found. Set --go or POSTSCA_GO.")
    sdk = str(Path(sdk).resolve())
    out.mkdir(exist_ok=True, parents=True)
    root = Path(__file__).resolve().parent
    failed = []
    for name, expected in CASES.items():
        fixture = root / name
        subprocess.run([sdk, "run", "."], cwd=fixture / "app", check=True)
        report = out / (name + ".json")
        command = [
            sys.executable, "-m", "postsca", "analyze",
            "--sca-format", "cyclonedx-json", "--sca", str(root / "input.cdx.json"),
            "--project", str(fixture / "app"), "--profiles", str(fixture / "profiles"),
            "--go", sdk, "--out", str(report),
        ]
        subprocess.run(command, cwd=repo, check=True)
        document = json.loads(report.read_bytes())
        scenario, = document["analysis"]["findings"][0]["scenarios"]
        rows = {c["condition_id"]: c for c in scenario["condition_results"]}
        actual = {key: row["status"] for key, row in rows.items()}
        decision_ok = name == "read-only-method" or all(
            c["verdict"] != "EXCLUDED" for c in scenario["candidates"]
        )
        passed = decision_ok and actual.keys() == expected.keys() and all(
            actual[k] in values for k, values in expected.items()
        )
        if passed and name == "alias":
            def sites(row):
                return {(e["file"], e["line"], e["column"], e["sha256"])
                        for e in row["basis"]["evidence"]}
            first = sites(rows["alias_present"])
            passed = bool(first) and first == sites(rows["canonical_present"])
        print(name, "PASS" if passed else "FAIL", actual, flush=True)
        if not passed:
            failed.append(name)
    return int(bool(failed))


if __name__ == "__main__":
    sys.exit(main())
