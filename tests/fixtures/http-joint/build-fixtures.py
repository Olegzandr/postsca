"""Rebuild deterministic synthetic profile inputs and their offline Go module."""
from copy import deepcopy
import hashlib
import json
from pathlib import Path
import zipfile

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
MODULE = "example.org/http-joint-api"


def save(path, value):
    path.parent.mkdir(parents=True, exist_ok=True)
    # Keep the original fixture bytes and hashes on both Windows and Linux.
    path.write_text(json.dumps(value, indent=2, ensure_ascii=False) + "\n", encoding="utf-8", newline="\r\n")


def main():
    base = json.loads((HERE.parent / "shape-registry/profiles/label-feasible-0/fixture/1.json").read_bytes())
    support = {"basis": "stated", "rationale": "Synthetic ordinary-API acceptance case specified by this fixture.",
               "evidence": [{"source": "fixture", "locator": "tests/fixtures/http-joint/expectations.json"}]}
    base["vulnerability"]["id"] = "CVE-2099-0712"
    base["components"][0]["name"] = MODULE
    base["components"][0]["affected"]["support"] = deepcopy(support)
    base["sources"][0].update(url="urn:postsca:test:http-joint", title="Ordinary HTTP joint condition controls")
    base["coverage"]["support"] = deepcopy(support)
    scenario = base["scenarios"][0]
    scenario["id"] = "http_joint"
    scenario["title"] = "One HTTP input, selected call and argument"
    scenario["support"] = deepcopy(support)
    scenario["bindings"][0]["selector"]["package"] = MODULE
    scenario["bindings"].append({"id": "actor", "kind": "principal", "description": "Admitted client in http-admitted-body/1.",
                                 "selector": {"kind": "role", "role": "actor.untrusted"}})
    for cond in scenario["conditions"]:
        cond["support"] = deepcopy(support)
    scenario["conditions"].insert(1, {"id": "controlled", "kind": "data_control", "support": deepcopy(support),
        "parameters": {"subject": "input", "actor": "actor", "extent": "choose", "at": "target"}})
    ordinary = {"all": [{"condition": name} for name in ("reachable", "controlled", "shape")]}
    scenario["logic"] = ordinary
    variants = ("ordinary", "argument1", "mixed-arguments", "actual", "any-first", "any-last", "not-unknown", "two-feasible")
    for api in ("label", "pad"):
        for variant in variants:
            p = deepcopy(base)
            p["profile_id"] = f"synthetic:http-joint:{api}:{variant}"
            s = p["scenarios"][0]
            s["bindings"][0]["selector"]["names"] = ["Label" if api == "label" else "(*Pad).Stamp"]
            if variant == "argument1":
                s["bindings"][1]["selector"]["index"] = 1
            elif variant == "mixed-arguments":
                b = deepcopy(s["bindings"][1]); b["id"] = "other_input"; b["selector"]["index"] = 1
                s["bindings"].append(b)
                s["conditions"][2]["parameters"]["subject"] = "other_input"
            elif variant == "actual":
                s["conditions"][2]["parameters"]["interpretation"] = "actual"
            elif variant in ("any-first", "any-last", "not-unknown"):
                unknown = deepcopy(s["conditions"][2]); unknown["id"] = "unobserved_actual"
                unknown["parameters"]["interpretation"] = "actual"
                s["conditions"].append(unknown)
                if variant == "not-unknown":
                    s["logic"]["all"].append({"not": {"condition": unknown["id"]}})
                else:
                    branches = [deepcopy(ordinary), {"condition": unknown["id"]}]
                    s["logic"] = {"any": branches if variant == "any-first" else branches[::-1]}
            elif variant == "two-feasible":
                again = deepcopy(s["conditions"][2]); again["id"] = "same_value_shape"
                s["conditions"].append(again); s["logic"]["all"].append({"condition": again["id"]})
            store = HERE / "profiles" / f"{api}-{variant}"
            save(store / "fixture/1.json", p)
            save(store / "index.json", {"store_version": 1, "active": [{"cve": p["vulnerability"]["id"],
                 "component": MODULE, "ecosystem": "Go", "profile_id": p["profile_id"], "revision": 1, "path": "fixture/1.json"}]})
    save(HERE / "input.cdx.json", {"bomFormat": "CycloneDX", "specVersion": "1.6", "version": 1,
         "components": [{"type": "library", "name": MODULE, "version": "v1.0.0", "purl": f"pkg:golang/{MODULE}@v1.0.0", "bom-ref": "api"}],
         "vulnerabilities": [{"id": "CVE-2099-0712", "description": "Synthetic functional test, not a real vulnerability.", "affects": [{"ref": "api"}]}]})
    proxy = HERE.parent / "go-proxy" / MODULE / "@v"
    proxy.mkdir(parents=True, exist_ok=True)
    (proxy / "list").write_bytes(b"v1.0.0\r\n")
    (proxy / "v1.0.0.mod").write_bytes((HERE / "api/go.mod").read_bytes())
    save(proxy / "v1.0.0.info", {"Version": "v1.0.0", "Time": "2026-11-21T00:00:00Z"})
    with zipfile.ZipFile(proxy / "v1.0.0.zip", "w", zipfile.ZIP_DEFLATED) as archive:
        for path in sorted((HERE / "api").glob("*")):
            info = zipfile.ZipInfo(f"{MODULE}@v1.0.0/{path.name}", (2026, 11, 21, 0, 0, 0))
            info.external_attr = 0o644 << 16
            info.compress_type = zipfile.ZIP_DEFLATED
            archive.writestr(info, path.read_bytes())
    save(HERE / "dependency-manifest.json", {"module": MODULE, "version": "v1.0.0",
        "files": [{"path": str(p.relative_to(ROOT)).replace("\\", "/"), "sha256": hashlib.sha256(p.read_bytes()).hexdigest()}
                  for p in sorted(proxy.glob("*"))]})


if __name__ == "__main__":
    main()
