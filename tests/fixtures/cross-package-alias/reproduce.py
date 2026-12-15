"""Run two controls for operation/present using the same local Go module."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--repo", required=True, type=Path, help="directory containing postsca/")
    parser.add_argument("--out", required=True, type=Path, help="directory for new CLI reports")
    parser.add_argument("--go", default=os.environ.get("POSTSCA_GO", "go"))
    args = parser.parse_args()
    sdk = shutil.which(args.go)
    if sdk is None:
        parser.error("Go SDK unavailable. Set --go or POSTSCA_GO.")
    sdk = str(Path(sdk).resolve())
    base = Path(__file__).resolve().parent
    repo, out = args.repo.resolve(), args.out.resolve()
    out.mkdir(parents=True, exist_ok=True)
    app = base / "app"
    run = subprocess.run([sdk, "run", "."], cwd=app, capture_output=True, text=True, check=True)
    if "impl.Handle.Close: 1" not in (run.stdout + run.stderr).splitlines():
        raise RuntimeError("The independent runtime counter did not confirm the method call")
    src = app / "main.go"
    lines = src.read_text(encoding="utf-8").splitlines()
    line, = [i for i, text in enumerate(lines, 1) if "h.Close()" in text]
    site = (str(src.resolve()), line, lines[line - 1].index("(") + 1, hashlib.sha256(src.read_bytes()).hexdigest())
    overall = True
    for name, receiver in (("alias", "Handle"), ("distinct", "Other")):
        with tempfile.TemporaryDirectory() as temp_dir:
            store = Path(temp_dir) / "profiles"
            shutil.copytree(base / "profiles", store)
            if name == "distinct":
                path = store / "presence/1.json"
                profile = json.loads(path.read_bytes())
                profile["scenarios"][0]["bindings"][0]["selector"]["names"] = [f"({receiver}).Close"]
                path.write_text(json.dumps(profile, indent=2) + "\n", encoding="utf-8")
            output = out / (name + ".json")
            subprocess.run([sys.executable, "-m", "postsca", "analyze",
                            "--sca-format", "cyclonedx-json", "--sca", str(base / "input.cdx.json"),
                            "--profiles", str(store), "--project", str(app), "--package", "./...",
                            "--go", sdk, "--out", str(output)], cwd=repo, check=True)
        finding, = json.loads(output.read_bytes())["analysis"]["findings"]
        scenario, = finding["scenarios"]
        rows = {r["condition_id"]: r for r in scenario["condition_results"]}
        lookup = rows["alias_present"]
        canonical = rows["canonical_present"]
        def sites(row):
            return {(str(Path(e["file"]).resolve()), e["line"], e["column"], e["sha256"])
                    for e in row["basis"]["evidence"]}
        passed = canonical["status"] == "TRUE" and sites(canonical) == {site}
        candidates = [(c["verdict"], c["reason_code"]) for c in scenario["candidates"]]
        if name == "alias":
            passed &= (lookup["status"] == "TRUE" and sites(lookup) == {site}
                       or lookup["status"] == "UNKNOWN" and bool(lookup["basis"]["code"]))
            passed &= all(verdict != "EXCLUDED" for verdict, _ in candidates)
        else:
            passed &= lookup["status"] == "FALSE" and lookup["inspected_scope"]["covers_typed_build"]
        print(name, "PASS" if passed else "FAIL", "public:", lookup["status"],
              "canonical:", canonical["status"], "candidates:", candidates, "CVE:", finding["cve_result"]["verdict"])
        overall &= passed
    return 0 if overall else 1


if __name__ == "__main__":
    sys.exit(main())
