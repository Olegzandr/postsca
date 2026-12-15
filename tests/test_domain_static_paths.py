"""Use normal CLI analysis on inert programs and a synthetic profile."""

import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

from postsca.go_runner import GoRunner
from postsca.profile_validation import validate_profile
from postsca.target_context import context_identity
from tests.stage4_cli import write_json
from tests.test_operation_contract import GO, ROOT


FIXTURE = ROOT / "tests/fixtures/planner-any/profiles/alternatives/1.json"
MODULE = "example.org/domain-static-control"


def control_profile():
    profile = json.loads(FIXTURE.read_bytes())
    profile.update(schema_version="0.4.24", catalog_version="0.3.21",
                   **{"$schema": "urn:vkr:cve-profile:schema:0.4.24"})
    profile["components"][0]["name"] = MODULE
    profile["vulnerability"]["id"] = "CVE-2099-1180"
    support = profile["coverage"]["support"]
    support["evidence"][0]["locator"] = "fragment:fixture_1"
    runtime = {"id": "runtime", "kind": "context", "description": "Selected process.",
               "selector": {"kind": "root_context", "name": "runtime"}}
    exchange = {"id": "exchange", "kind": "object", "description": "This HTTP exchange.",
                "selector": {"kind": "domain_object", "type": "web.http.exchange", "context": "runtime"}}
    profile["scenarios"] = [{"id": scenario, "title": scenario, "effect": "resource_exhaustion",
        "component_refs": ["mod"], "bindings": [runtime, exchange], "support": support, "known_gaps": [],
        "conditions": [{"id": "setting", "kind": "domain_property", "support": support,
            "parameters": {"subject": "exchange", "property": prop, "operator": "eq", "expected": {"literal": value}},
            "manual_question": "What is the value for this HTTP exchange?"}], "logic": {"condition": "setting"}}
        for scenario, prop, value in (
            ("protocol", "web.http.forwarded_protocol", "http1"),
            ("part", "web.http.message_part_processed", "response_headers"),
            ("declared", "web.http.message_part_processed", "request_trailer_declarations"),
            ("framing", "web.http.response_framing_valid", True),
            ("origin", "web.input.origin", "untrusted_peer"))]
    return profile


THROUGH_EMBED = '''package main
import (
    _ "embed"
    "encoding/json"
    "net/http"
    "net/http/httputil"
)
//go:embed protocols.json
var configJSON string

func main() {
    var settings map[string]bool
    _ = json.Unmarshal([]byte(configJSON), &settings)
    var protocols http.Protocols
    protocols.SetHTTP1(settings["plain"])
    protocols.SetUnencryptedHTTP2(settings["h2c"])
    proxy := &httputil.ReverseProxy{Rewrite: func(p *httputil.ProxyRequest) {
        p.Out.URL.Scheme, p.Out.URL.Host = "http", "127.0.0.1:8081"
    }}
    server := &http.Server{Addr: "127.0.0.1:0", Handler: proxy, Protocols: &protocols}
    _ = server.ListenAndServe()
}
'''

OTHER_SERVER = '''package main
import ("net/http"; "net/http/httputil")
func main() {
    var protocols http.Protocols
    protocols.SetHTTP1(true)
    other := &http.Server{Handler: http.NotFoundHandler(), Protocols: &protocols}
    _ = other
    server := &http.Server{Handler: &httputil.ReverseProxy{Rewrite: func(p *httputil.ProxyRequest) {
        p.Out.URL.Scheme, p.Out.URL.Host = "http", "127.0.0.1:8081"
    }}}
    _ = server.ListenAndServeTLS("", "")
}
'''

CONSTANT_RESPONSE = r'''package main
import ("bufio"; "net/http"; "strings")
func main() {
    _, _ = http.ReadResponse(bufio.NewReader(strings.NewReader("HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok")), nil)
}
'''

CONSTANT_REQUEST = r'''package main
import ("bufio"; "net/http"; "strings")
func main() {
    _, _ = http.ReadRequest(bufio.NewReader(strings.NewReader("POST / HTTP/1.1\r\nHost: example.test\r\nTransfer-Encoding: chunked\r\nTrailer: Progress\r\n\r\n0\r\n\r\n")))
}
'''


@unittest.skipUnless(GO, "Requires the Go helper")
class DomainStaticPathsCLI(unittest.TestCase):
    def test_bound_repository_and_runtime_paths(self):
        with tempfile.TemporaryDirectory() as temporary:
            out = Path(os.environ.get("POSTSCA_RECORD_DOMAIN_PATHS", temporary)).resolve()
            out.mkdir(parents=True, exist_ok=True)
            store = out / "profiles"
            store.mkdir(exist_ok=True)
            profile = control_profile()
            self.assertEqual(validate_profile(profile), [])
            write_json(store / "profile.json", profile)
            write_json(store / "index.json", {"store_version": 1, "active": [{"cve": profile["vulnerability"]["id"],
               "component": MODULE, "ecosystem": "Go", "profile_id": profile["profile_id"], "revision": 1,
               "path": "profile.json"}]})
            sca = out / "input.cdx.json"
            write_json(sca, {"bomFormat": "CycloneDX", "specVersion": "1.6", "version": 1,
                "components": [{"type": "application", "bom-ref": "main", "name": MODULE, "purl": f"pkg:golang/{MODULE}"}],
                "vulnerabilities": [{"id": profile["vulnerability"]["id"], "affects": [{"ref": "main"}]}]})
            cases = {
                "http1": (THROUGH_EMBED, {"plain": True, "h2c": False}, False, "TRUE"),
                "http2": (THROUGH_EMBED, {"plain": False, "h2c": True}, False, "FALSE"),
                "both": (THROUGH_EMBED, {"plain": True, "h2c": True}, False, "UNKNOWN"),
                "missing": (THROUGH_EMBED, {"h2c": False}, False, "UNKNOWN"),
                "different-server": (OTHER_SERVER, {"plain": True, "h2c": False}, False, "UNKNOWN"),
                "with-context": (OTHER_SERVER, None, True, "TRUE"),
                "constant-response": (CONSTANT_RESPONSE, None, False, "UNKNOWN"),
                "constant-request": (CONSTANT_REQUEST, None, False, "UNKNOWN"),
            }
            for label, (source, settings, with_context, expected) in cases.items():
                with self.subTest(label=label):
                    self.check_case(out / label, store, profile, sca, source, settings, with_context, expected)

    def check_case(self, folder, store, profile, sca, source, settings, with_context, expected):
        app = folder / "app"
        app.mkdir(parents=True, exist_ok=True)
        (app / "go.mod").write_text(f"module {MODULE}\n\ngo 1.26.0\n", encoding="utf-8")
        (app / "main.go").write_text(source, encoding="utf-8")
        if settings is not None:
            write_json(app / "protocols.json", settings)
        report = folder / "analyze.json"
        command = [sys.executable, "-m", "postsca", "analyze", "--sca-format", "cyclonedx-json", "--sca", str(sca),
                   "--profiles", str(store), "--project", str(app), "--go", str(GO), "--out", str(report)]
        if with_context:
            context = folder / "context.json"
            record = {"id": "test", "root": "runtime", "path": ["domain_observation", profile["profile_id"], "1",
                      "protocol", "synthetic-run", "exchange-a"], "value": {"bindings": {
                        "runtime": {"id": "process", "root": "runtime"},
                        "exchange": {"id": "exchange-a", "type": "web.http.exchange", "parent": "process",
                                     "properties": {"web.http.forwarded_protocol": "http1"}}}},
                      "provenance": {"origin": "target", "source": "synthetic fixture", "locator": "exchange-a"}}
            write_json(context, {"protocol_version": "2.0.0", **context_identity(GoRunner(app, go=GO)), "values": [record]})
            command.extend(["--context", str(context)])
        run = subprocess.run(command, cwd=ROOT, capture_output=True, timeout=240)
        write_json(folder / "command.json", {"argv": command, "cwd": str(ROOT), "exit_code": run.returncode})
        self.assertEqual(run.returncode, 0, run.stderr.decode(errors="replace"))
        analysis = json.loads(report.read_bytes())["analysis"]
        self.assertEqual(analysis["technical_result"]["status"], "COMPLETE")
        finding, = analysis["findings"]
        self.assertEqual(finding["profile"]["status"], "selected", finding["profile"])
        self.assertEqual(finding["cve_result"]["verdict"], "UNKNOWN")
        results = {scenario["scenario_id"]: scenario["condition_results"][0] for scenario in finding["scenarios"]}
        self.assertEqual(results["protocol"]["value"], expected, results["protocol"]["basis"])
        if expected != "UNKNOWN":
            fact, = results["protocol"]["basis"]["object_observations"]
            self.assertEqual(fact["proof"]["kind"], "target_context" if with_context else "typed_path")
            if not with_context:
                self.assertEqual(fact["proof"]["snapshot_id"], analysis["snapshot_id"])
                self.assertTrue(any(Path(item["file"]) == app / "protocols.json" and item["line"] in (2, 3)
                                    for item in fact["proof"]["evidence"]))
        if source == CONSTANT_RESPONSE:
            self.assertEqual({key: results[key]["value"] for key in ("part", "framing", "origin")},
                             {"part": "TRUE", "framing": "TRUE", "origin": "FALSE"})
        if source == CONSTANT_REQUEST:
            self.assertEqual(results["declared"]["value"], "TRUE")
            self.assertEqual(results["part"]["value"], "FALSE")
