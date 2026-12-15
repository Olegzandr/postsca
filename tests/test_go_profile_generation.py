"""Exercise both CLI entry points with real admission and a local typed Go build."""
from io import BytesIO
from hashlib import sha256
import json
from pathlib import Path
from shutil import copytree
import sys
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

from postsca import go_profile_generation as generation
from postsca import go_profile_sources as sources
from postsca.__main__ import main
from postsca.profile_pipeline_validation import json_bytes, write_json
from tests.test_operation_contract import GO, PROJECT, ROOT


FIXTURE = ROOT / "tests/fixtures/snapshot-planner"
CVE = "CVE-2099-0001"
GO_ID = "GO-2099-0001"
GHSA = "GHSA-2345-6789-cfgh"
MODULE = "example.org/postsca-operation-control"
DESCRIPTION = ("Synthetic regression advisory. The Go module example.org/postsca-operation-control "
               "before v1.0.0 has a CPU-consumption scenario requiring both First and Second.")


def public_record(url):
    if url == sources.GO_INDEX:
        return json_bytes([{"id": GO_ID, "aliases": [CVE, GHSA]}])
    if url == sources.GO_API + GO_ID + ".json":
        return json_bytes({"id": GO_ID, "aliases": [CVE, GHSA], "details": DESCRIPTION,
                           "affected": [{"package": {"ecosystem": "Go", "name": MODULE}}]})
    if url == sources.CVE_API + CVE:
        return json_bytes({"cveMetadata": {"cveId": CVE, "state": "PUBLISHED"},
                           "containers": {"cna": {"descriptions": [{"lang": "en", "value": DESCRIPTION}]}}})
    if url.startswith(sources.GHSA_API.rstrip("/") + "?"):
        return json_bytes([{"ghsa_id": GHSA}])
    if url == sources.GHSA_API + GHSA:
        return json_bytes({"ghsa_id": GHSA, "cve_id": CVE, "summary": DESCRIPTION,
                           "vulnerabilities": [{"package": {"ecosystem": "go", "name": MODULE}}]})
    raise AssertionError("Unexpected public source URL: " + url)


def model_reply(context, *, accept):
    fragment = next(f for f in context["fragments"] if f["text"] == DESCRIPTION)
    refs = [{"source": fragment["source_id"], "locator": "fragment:" + fragment["id"]}]
    if "required_checks" in context:
        checks = [{"pointer": p, "status": "passed", "reason": "Matches the synthetic advisory.",
                   "evidence": refs} for p in context["required_checks"]]
        if not accept:
            check = next(c for c in checks if c["pointer"] == "/scenarios/0/logic")
            check.update(status="unverified", reason="The second prerequisite needs independent evidence.")
        return {"checks": checks, "subject_sha256": context["subject_sha256"],
                "source_package_sha256": context["source_package_sha256"]}
    profile = json.loads((FIXTURE / "profiles/presence/1.json").read_bytes())
    profile.update(profile_id=context["profile_id"], revision=context["revision"],
                   schema_version=context["profile_schema"]["properties"]["schema_version"]["const"],
                   catalog_version=context["catalog"]["version"], **{"$schema": context["profile_schema"]["$id"]})
    profile["vulnerability"]["id"] = context["target"].get("id") or context["target"]["cve"]
    profile["vulnerability"]["aliases"] = context["aliases"]
    source = next(s for s in context["sources"] if s["id"] == fragment["source_id"])
    profile["sources"] = [{"id": source["id"], "kind": source["kind"], "title": "Synthetic registry entry",
                           "url": source["url"], "retrieved_on": source["retrieved_on"]}]
    scenario = profile["scenarios"][0]
    profile["coverage"].update(mode="complete_for_component_scope", known_gaps=[])
    scenario["known_gaps"] = []
    for item in (profile["coverage"], profile["components"][0]["affected"], scenario, *scenario["conditions"]):
        item["support"] = {"basis": "stated", "rationale": "Synthetic regression advisory.", "evidence": refs}
    return {"profile": profile, "conflicts": [], "unresolved": []}


class GoProfileGenerationTests(unittest.TestCase):
    @unittest.skipUnless(GO, "Go is required for the end-to-end analysis check")
    def test_standalone_advisory_generated_once_then_selected_offline(self):
        for identifier in (GO_ID, GHSA):
            with self.subTest(identifier=identifier), TemporaryDirectory() as temp:
                root = Path(temp)
                registry = root / "registry"
                write_json(registry / "index.json", {"store_version": 1, "active": []})
                sca = json.loads((FIXTURE / "input.cdx.json").read_bytes())
                finding = dict(sca["vulnerabilities"][0], id=identifier)
                sca["vulnerabilities"] = [finding, finding]
                write_json(root / "sca.json", sca)
                args = ["--sca-format", "cyclonedx-json", "--sca", str(root / "sca.json"),
                        "--profiles", str(registry), "--out", str(root / "report.json")]

                def record(url):
                    if url == sources.GO_INDEX:
                        return json_bytes([])
                    obj = json.loads(public_record(url))
                    obj.pop("cve_id", None)
                    obj.pop("aliases", None)
                    return json_bytes(obj)

                def respond(stage, instructions, context, **kwargs):
                    self.assertEqual(context["target"], {"id": identifier, "ecosystem": "Go", "component": MODULE})
                    return model_reply(context, accept=True)

                sources._go_index.cache_clear()
                self.addCleanup(sources._go_index.cache_clear)
                with patch.object(sources, "_fetch", side_effect=record):
                    package = root / "sources"
                    sources.collect_sources(identifier, MODULE, [], package)
                with patch.object(sources, "_fetch", side_effect=AssertionError("unexpected fetch")), \
                        patch.object(generation, "call_model", side_effect=respond) as model:
                    with patch.object(sys, "argv", ["postsca", "generate-missing", *args,
                                                    "--source-package", str(package)]):
                        self.assertEqual(main(), 0)
                    pair, = json.loads((root / "report.json").read_bytes())["profile_generation"]["pairs"]
                    self.assertEqual((pair["status"], pair["advisory_id"], pair["cve"], pair["finding_indices"]),
                                     ("admitted", identifier, None, [0, 1]), pair)
                    self.assertEqual([call.args[0] for call in model.call_args_list], ["generate", "verify"])
                    model.reset_mock()
                    for command, flags in (("generate-missing", []),
                                           ("analyze", ["--project", str(PROJECT), "--go", str(GO)])):
                        with patch.object(sys, "argv", ["postsca", command, *args, *flags]):
                            self.assertEqual(main(), 0)
                    model.assert_not_called()
                report = json.loads((root / "report.json").read_bytes())
                self.assertNotIn("profile_generation", report)
                for row in report["analysis"]["findings"]:
                    self.assertEqual(row["profile"]["status"], "selected")
                    self.assertEqual(row["cve_result"]["verdict"], "EXCLUDED")

    def test_corrected_bytes_survive_unavailable_sources(self):
        with TemporaryDirectory() as temp:
            root = Path(temp)
            submitted = b'{"submitted": true}\r\n'
            with patch.object(sources, "collect_sources", side_effect=OSError("source unavailable")), \
                    patch.object(generation, "call_model", side_effect=AssertionError("unexpected model call")):
                result = generation.generate_missing_pair(cve=CVE, component=MODULE, aliases=[],
                    profiles=root / "registry", work=root / "work", draft=submitted)
            self.assertEqual(result["status"], "draft_only")
            self.assertIn("source unavailable", result["reason"])
            self.assertEqual(Path(result["submitted_profile"]).read_bytes(), submitted)
            self.assertEqual(result["submitted_sha256"], sha256(submitted).hexdigest())

    @unittest.skipUnless(GO, "Go is required for the end-to-end analysis check")
    def test_frozen_source_replay_and_same_run_analysis(self):
        with TemporaryDirectory() as temp:
            root = Path(temp)
            store, work = root / "profiles", root / "attempts"
            write_json(store / "index.json", {"store_version": 1, "active": []})
            sca = json.loads((FIXTURE / "input.cdx.json").read_bytes())
            duplicate = dict(sca["vulnerabilities"][0], id=GHSA, references=[{"id": CVE}])
            sca["vulnerabilities"].append(duplicate)
            write_json(root / "sca.json", sca)
            args = ["--sca-format", "cyclonedx-json", "--sca", str(root / "sca.json"), "--profiles", str(store),
                    "--generation-model", "test-model", "--generation-work", str(work), "--out", str(root / "out.json")]
            requests = []
            accept = False

            def respond(method, path, *, body, headers):
                self.assertEqual((method, path), ("POST", "/v1/responses"))
                envelope = json.loads(body)
                self.assertFalse(envelope["store"])
                self.assertEqual(envelope["tools"], [])
                self.assertNotIn("previous_response_id", envelope)
                context = json.loads(envelope["input"])
                self.assertEqual(context["target"]["component"], MODULE)
                requests.append(envelope)
                answer = model_reply(context, accept=accept)
                raw = json_bytes({"status": "completed", "output": [{"type": "message", "role": "assistant",
                    "content": [{"type": "output_text", "text": json.dumps(answer)}]}]})
                conn.getresponse.return_value.status = 200
                conn.getresponse.return_value.read.side_effect = BytesIO(raw).read

            sources._go_index.cache_clear()
            self.addCleanup(sources._go_index.cache_clear)
            with patch.dict("os.environ", {"OPENAI_API_KEY": "test-only"}), \
                    patch.object(generation, "HTTPSConnection") as transport:
                conn = transport.return_value
                conn.request.side_effect = respond
                with patch.object(sources, "_fetch", side_effect=public_record), \
                        patch.object(sys, "argv", ["postsca", "generate-missing", *args]):
                    self.assertEqual(main(), 0)
                failure = json.loads((root / "out.json").read_bytes())["profile_generation"]["pairs"]
                self.assertEqual(len(failure), 1)
                self.assertEqual(failure[0]["status"], "draft_only", failure)
                self.assertIn("second prerequisite", failure[0]["reason"])
                self.assertFalse(json.loads((store / "index.json").read_bytes())["active"])
                self.assertTrue((Path(failure[0]["work"]) / "pipeline/drafts/profile.json").is_file())
                self.assertEqual(len(requests), 2)
                package = failure[0]["source_package"]
                collection = root / "saved-packages"
                copytree(package, collection / "advisory")
                malformed = collection / "unrelated" / generation.MANIFEST
                malformed.parent.mkdir()
                malformed.write_bytes(b"{")
                accept = True
                with patch.object(sources, "_fetch", side_effect=AssertionError("Replay accessed the network")), \
                        patch.object(sys, "argv", ["postsca", "analyze", "--generate-missing", *args,
                            "--source-package", str(collection), "--project", str(PROJECT), "--go", str(GO)]):
                    self.assertEqual(main(), 0)
                    self.assertEqual(generation.resolve_cve_aliases(GHSA.upper(), MODULE, package), [CVE])
                report = json.loads((root / "out.json").read_bytes())
                pair, = report["profile_generation"]["pairs"]
                self.assertEqual(pair["status"], "admitted", pair)
                self.assertIn(str(malformed.resolve()), pair["source_package_diagnostics"][0])
                self.assertEqual(report["analysis"]["technical_result"]["status"], "COMPLETE")
                self.assertEqual(len(report["analysis"]["findings"]), 2)
                for row in report["analysis"]["findings"]:
                    self.assertEqual(row["profile"]["status"], "selected")
                    self.assertEqual(row["cve_result"]["verdict"], "EXCLUDED")
                self.assertEqual(len(requests), 4)
                self.assertNotEqual(requests[0]["instructions"], requests[1]["instructions"])
                self.assertEqual(transport.call_count, 4)

                revised = json.loads((Path(failure[0]["work"]) / "pipeline/drafts/profile.json").read_bytes())
                revised["scenarios"][0]["conditions"][1]["support"]["rationale"] = DESCRIPTION
                submitted = root / "corrected.json"
                submitted.write_bytes(json.dumps(revised, ensure_ascii=False).encode("utf-8") + b"\r\n")
                other_store = root / "reviewed"
                write_json(other_store / "index.json", {"store_version": 1, "active": []})
                args[args.index("--profiles") + 1] = str(other_store)
                with patch.object(sources, "_fetch", side_effect=AssertionError("Replay accessed the network")), \
                        patch.object(sys, "argv", ["postsca", "generate-missing", *args,
                            "--source-package", package, "--draft", str(submitted)]):
                    self.assertEqual(main(), 0)
                revised_pair, = json.loads((root / "out.json").read_bytes())["profile_generation"]["pairs"]
                self.assertEqual(revised_pair["status"], "admitted", revised_pair)
                self.assertEqual(len(requests), 5)
                self.assertEqual(requests[-1]["instructions"], requests[1]["instructions"])
                active, = json.loads((other_store / "index.json").read_bytes())["active"]
                self.assertEqual((other_store / active["path"]).read_bytes(), submitted.read_bytes())
