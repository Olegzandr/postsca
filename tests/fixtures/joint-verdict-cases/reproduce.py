"""Check scenario-level support in the normal postsca analyze command."""
import argparse
import copy
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys


POSSIBLE = "EXPLOITATION_POSSIBLE"
UNKNOWN = "UNKNOWN"


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--repo", required=True, type=Path, help="directory containing postsca/")
    parser.add_argument("--out", required=True, type=Path, help="directory for per-case stores and reports")
    parser.add_argument("--go", default=os.environ.get("POSTSCA_GO", "go"))
    args = parser.parse_args()
    base = Path(__file__).resolve().parent
    repo, out = args.repo.resolve(), args.out.resolve()
    out.mkdir(parents=True, exist_ok=True)
    sdk = shutil.which(args.go)
    if not sdk:
        parser.error("Missing Go SDK. Set --go or POSTSCA_GO.")
    sdk = str(Path(sdk).resolve())
    # Only the synthetic dependency is served locally. The CLI inherits the
    # caller's proxy configuration for public analyzer dependencies.
    env = dict(os.environ, GOENV="off", GOWORK="off", GOTOOLCHAIN="local",
               GOPROXY=(base.parent / "go-proxy").as_uri(), GONOPROXY="none", GONOSUMDB="example.org/*",
               GOMODCACHE=str(repo / ".postsca-cache/mod"), GOFLAGS="-mod=readonly")
    subprocess.run([sdk, "-C", str(base / "app"), "mod", "download"], env=env, check=True)
    checks = {
        "stated": ([POSSIBLE], POSSIBLE),
        "scenario-hypothesis": ([UNKNOWN], UNKNOWN),
        "mixed": ([UNKNOWN, POSSIBLE], POSSIBLE),
        "condition-hypothesis": ([UNKNOWN], UNKNOWN),
    }
    passed = True
    summary = {}
    for name, (want_scenarios, want_cve) in checks.items():
        folder = out / name
        store = folder / "profiles"
        shutil.copytree(base / "profiles", store, dirs_exist_ok=True)
        path = store / "receiver/1.json"
        profile = json.loads(path.read_bytes())
        scenario = profile["scenarios"][0]
        if name == "mixed":
            independent = copy.deepcopy(scenario)
            independent["id"] = "independent_stated"
            profile["scenarios"].append(independent)
        if name in {"scenario-hypothesis", "mixed"}:
            scenario["support"]["basis"] = "hypothesis"
        if name == "condition-hypothesis":
            scenario["conditions"][0]["support"]["basis"] = "hypothesis"
        path.write_text(json.dumps(profile, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
        report = folder / "analysis.json"
        subprocess.run(
            [sys.executable, "-m", "postsca", "analyze", "--sca-format", "cyclonedx-json",
             "--sca", str(base / "input.cdx.json"), "--profiles", str(store), "--project", str(base / "app"),
             "--package", ".", "--go", sdk, "--out", str(report)], cwd=repo, check=True,
        )
        analysis = json.loads(report.read_bytes())["analysis"]
        finding, = analysis["findings"]
        observed_rows = []
        for sc in finding["scenarios"]:
            observed_rows.append({
                "id": sc["scenario_id"], "operations": [x["value"] for x in sc["condition_results"]],
                "joint": [j["response"]["status"] for j in sc.get("joint_checks", [])],
                "verdict": sc["verdict"],
            })
        cve = finding["cve_result"]["verdict"]
        ok = (analysis["technical_result"]["status"] == "COMPLETE"
              and [r["verdict"] for r in observed_rows] == want_scenarios and cve == want_cve)
        if name == "condition-hypothesis":
            ok = ok and observed_rows[0]["operations"] == [UNKNOWN, "TRUE"]
        else:
            ok = ok and all(r["operations"] == ["TRUE", "TRUE"] and r["joint"] == ["TRUE"] for r in observed_rows)
        passed = passed and ok
        summary[name] = {
            "expected_scenario_verdicts": want_scenarios, "expected_cve": want_cve,
            "observed_scenarios": observed_rows, "observed_cve": cve, "passed": ok,
        }
        print(name, "PASS" if ok else "FAIL", [r["verdict"] for r in observed_rows], cve)
    (out / "summary.json").write_text(json.dumps(summary, indent=2) + "\n", encoding="utf-8")
    return 0 if passed else 1


if __name__ == "__main__":
    sys.exit(main())
