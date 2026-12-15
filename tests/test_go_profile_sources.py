import json
from pathlib import Path
import tempfile
import unittest
from io import BytesIO
from zipfile import ZipFile
from unittest.mock import patch

from postsca import go_profile_sources as sources
from postsca.go_fix_sources import commit_projection
from postsca.go_release_sources import _api_excerpts, _direct_return_calls, release_build_header


class GoProfileSourceTests(unittest.TestCase):
    def test_release_excerpt_requires_exact_member_version_and_line_range(self):
        buffer = BytesIO()
        with ZipFile(buffer, "w") as archive:
            archive.writestr("example.org/widget@v1.2.0/pkg/a.go", "package pkg\nfunc A() {}\n")
        raw = buffer.getvalue()
        excerpt = sources.release_excerpt(raw, "example.org/widget", "v1.2.0", "pkg/a.go", [[2, 2]])
        self.assertEqual(excerpt["excerpts"][0]["text"], "func A() {}")
        self.assertEqual(excerpt["archive_sha256"], sources.sha(raw))
        for module, version, member, spans in [
            ("example.org/other", "v1.2.0", "pkg/a.go", [[1, 1]]),
            ("example.org/widget", "v1.2.1", "pkg/a.go", [[1, 1]]),
            ("example.org/widget", "v1.2.0", "../a.go", [[1, 1]]),
            ("example.org/widget", "v1.2.0", "pkg/a.go", [[1, 3]]),
        ]:
            with self.subTest(module=module, version=version, member=member, spans=spans), self.assertRaises(ValueError):
                sources.release_excerpt(raw, module, version, member, spans)

    def test_published_version_card_preserves_bounds_and_rejects_ambiguous_package(self):
        pkg = '<span class="f4 color-fg-default text-bold">example.org/widget</span>'
        page = (pkg + '<h2 class="heading">Affected versions</h2><div class="f4 color-fg-default" >&lt;= v1.2.0</div>'
                + '<h2 class="heading">Patched versions</h2><div class="f4 color-fg-default" >v1.3.0</div>')
        self.assertEqual(sources.published_version_card(page.encode()),
                         {"package":"example.org/widget", "affected":"<= v1.2.0", "patched":"v1.3.0"})
        with self.assertRaises(ValueError):
            sources.published_version_card((pkg + page).encode())
        author = ('<a class="author Link" href="/reviewer">reviewer</a> published '
                  '<span class="text-bold user-select-contain">GHSA-2345-6789-cfgh</span>')
        content = ('<div class="markdown-body comment-body p-0"><h3 dir="auto">Path 1. <code class="notranslate">Read()</code></h3>'
                   '<p>Example outside remediation.</p><h2 dir="auto">Remediation</h2>'
                   '<p dir="auto">Keep the checked limit.</p><pre><p>Example inside code.</p></pre>'
                   '<h2 dir="auto">References</h2><p>Unrelated note.</p></div>')
        extended = sources.published_version_card((page + author + content).encode(),
                                                  include_publication=True, include_remediation=True, include_paths=True)
        self.assertEqual(extended["remediation"], ["Keep the checked limit."])
        self.assertEqual(extended["publisher"], "reviewer")
        self.assertEqual(extended["advisory_id"], "GHSA-2345-6789-cfgh")
        self.assertEqual(extended["documented_paths"], ["Path 1. Read()"])

    def test_unaffected_scope_projection_omits_examples_and_other_sections(self):
        description = ("## Details\nExamples and procedure.\n### Not affected\n"
                       "Local mode is not affected.\n"
                       "For example, this input is unaffected.\n"
                       "```text\nThis executable is unaffected.\n```\n"
                       "## Workarounds\nAnother setting is unaffected.\n")
        _, = findings = sources._advisory_exclusion_fragments("upstream_1",description)
        self.assertEqual(findings[0]["text"], "Local mode is not affected.")
        self.assertEqual(findings[0]["locator"], "/description/unaffected-line/4")
        self.assertEqual(findings[0]["sha256"], sources.sha(findings[0]["text"].encode()))

    def test_release_note_scope_requires_a_verified_link_to_same_published_tag(self):
        tag = "v1.2.3"
        url = f"https://github.com/fixture/widget/releases/tag/{tag}"
        endpoint = f"https://api.github.com/repos/fixture/widget/git/ref/tags/{tag}"
        self.urls[sources._record_url(self.GO)]["references"].append({"url":url})
        self.urls[endpoint] = {"ref":"refs/tags/"+tag, "object":{"sha":self.REV}}
        bundle,_ = self.collect()
        verified_tag = next(row for row in bundle["sources"] if row["url"] == url)
        sid = "release_notes_" + verified_tag["id"]
        note = {"html_url":url, "tag_name":tag, "draft":False, "body":"## Security\nPublished scope."}
        path = f"originals/{sid}.json"
        raw = json.dumps(note).encode()
        (self.folder/path).write_bytes(raw)
        notes = {**verified_tag,"id":sid,"path":path,"sha256":sources.sha(raw),
                 "fetch_url":endpoint.replace("/git/ref/tags/", "/releases/tags/",1)}
        rows = [*bundle["sources"],notes]
        output = sources._assemble(self.folder,self.CVE,self.MODULE,rows,bundle["gaps"])
        self.assertIn("## Security\nPublished scope.", [f["text"] for f in output["fragments"]])
        with self.assertRaisesRegex(ValueError,"previously verified upstream link"):
            sources._assemble(self.folder,self.CVE,self.MODULE,
                              [row for row in rows if row["id"] != verified_tag["id"]],bundle["gaps"])
        raw = json.dumps({**note,"tag_name":"other-tag"}).encode()
        (self.folder/path).write_bytes(raw)
        notes["sha256"] = sources.sha(raw)
        with self.assertRaisesRegex(ValueError,"published repository tag"):
            sources._assemble(self.folder,self.CVE,self.MODULE,rows,bundle["gaps"])

    def test_config_observation_is_scoped_to_a_regression_test(self):
        from postsca.go_fix_sources import _observations
        patch_text = ("@@ -10,0 +10,5 @@\n+func TestOption(t *testing.T) {\n"
                      "+  helper.SetEnvConfig(t, &config.Compact, false)\n"
                      "+  // helper.SetEnvConfig(t, &config.Other, true)\n+}\n")
        def flags(path, enabled):
            observations = _observations(path, patch_text, include_test_configuration=enabled)
            return [x for x in observations if x["kind"] == "test_sets_config_flag"]
        self.assertEqual(flags("p_test.go", True), [{"kind":"test_sets_config_flag", "in":"TestOption",
                                                     "line":11, "field":"config.Compact", "value":False}])
        self.assertEqual(flags("p.go", True), [])
        self.assertEqual(flags("p_test.go", False), [])

    def test_build_header_is_scoped_to_named_release_and_production_file(self):
        buf = BytesIO()
        module = "example.org/fixture"
        with ZipFile(buf, "w") as z:
            z.writestr(module + "@v1.0.0/pkg/port.go", "//go:build solaris\n\npackage pkg\n")
            z.writestr(module + "@v1.0.0/pkg/comment.go", "/*\n//go:build linux\n*/\npackage pkg\n")
        data = release_build_header(buf.getvalue(), module, "v1.0.0", "pkg/port.go")
        self.assertEqual(data["build_header"], {"line": 1, "directive": "//go:build solaris"})
        for version, file in [("v1.0.1", "pkg/port.go"), ("v1.0.0", "pkg/port_test.go"),
                              ("v1.0.0", "../pkg/port.go"), ("v1.0.0", "pkg/comment.go")]:
            with self.subTest(file=file, version=version), self.assertRaises(ValueError):
                release_build_header(buf.getvalue(), module, version, file)

    CVE = "CVE-2099-12001"
    GO = "GO-2099-0001"
    GHSA = "GHSA-2345-6789-cfgh"
    MODULE = "github.com/fixture/widget"
    REV = "a" * 40

    def setUp(self):
        sources._go_index.cache_clear()
        self.addCleanup(sources._go_index.cache_clear)
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.folder = Path(temp.name) / "sources"
        self.fix = f"https://github.com/fixture/widget/commit/{self.REV}"
        self.fix_api = f"https://api.github.com/repos/fixture/widget/git/commits/{self.REV}"
        self.unknown = "https://github.com/fixture-impostor/widget/commit/" + self.REV
        self.foreign = "https://example.com/advisory"
        self.urls = {
            sources.GO_INDEX: [{"id": self.GO, "aliases": [self.CVE]}],
            sources.GHSA_API.rstrip("/") + "?cve_id=" + self.CVE + "&ecosystem=go&per_page=100": [
                {"ghsa_id": self.GHSA}],
            sources._record_url(self.CVE): {
                "cveMetadata": {"cveId": self.CVE, "state": "PUBLISHED"},
                "containers": {"cna": {"title": "Maintenance notice", "references": [{"url": self.foreign}]}},
            },
            sources._record_url(self.GO): {
                "id": self.GO, "aliases": [self.CVE, self.GHSA],
                "affected": [{"package": {"ecosystem": "Go", "name": self.MODULE},
                              "ranges": [{"type": "SEMVER", "events": [{"fixed": "2.0.0"}]}]}],
                "references": [{"url": self.unknown}, {"url": self.fix}],
            },
            sources._record_url(self.GHSA): {
                "ghsa_id": self.GHSA, "cve_id": self.CVE, "summary": "Published release notice",
                "vulnerabilities": [{"package": {"name": self.MODULE, "ecosystem": "go"},
                                     "first_patched_version": "2.0.0"}],
            },
            self.fix_api: {"sha": self.REV, "message": "Release maintenance change",
                           "parents": [], "tree": {"sha": "b" * 40}},
        }

    def fetch(self, url):
        if url not in self.urls:
            raise OSError("unavailable recorded endpoint")
        return json.dumps(self.urls[url]).encode()

    def collect(self, component=None, aliases=()):
        with patch.object(sources, "_fetch", side_effect=self.fetch) as network:
            result = sources.collect_sources(self.CVE, component or self.MODULE, aliases, self.folder)
        return result, [row.args[0] for row in network.call_args_list]

    def test_go_range_via_unique_module_matched_ghsa(self):
        self.urls[sources.GO_INDEX][0]["aliases"] = [self.GHSA]
        self.urls[sources._record_url(self.GO)]["aliases"] = [self.GHSA]
        manifest, _ = self.collect()
        self.assertEqual(set(manifest["aliases"]), {self.GO, self.GHSA})
        self.assertEqual(sources.load_sources(self.folder, self.CVE, self.MODULE), manifest)
        self.assertIn("/affected/0/ranges", [f["locator"] for f in manifest["fragments"]])

    def test_foreign_module_ghsa_cannot_vouch_for_go_alias(self):
        self.urls[sources.GO_INDEX][0]["aliases"] = [self.GHSA]
        self.urls[sources._record_url(self.GO)]["aliases"] = [self.GHSA]
        ghsa = self.urls[sources._record_url(self.GHSA)]
        ghsa["vulnerabilities"][0]["package"]["name"] += "/other"
        manifest, _ = self.collect()
        self.assertFalse(manifest["component_confirmed"])
        self.assertNotIn(self.GO, manifest["aliases"])

    def test_repository_version_fields_and_previous_format_replay(self):
        advisory = "https://github.com/fixture/widget/security/advisories/" + self.GHSA
        api = "https://api.github.com/repos/fixture/widget/security-advisories/" + self.GHSA
        record = self.urls[sources._record_url(self.GHSA)]
        record["references"] = [advisory]
        self.urls[api] = dict(ghsa_id=self.GHSA, cve_id=self.CVE, publisher={"login": "fixture"},
                              vulnerabilities=[{"package": {"name": self.MODULE},
                                                "vulnerable_version_range": "<= 1.9.9",
                                                "patched_versions": "1.10.0"}])
        bundle, _ = self.collect()
        upstream = next(row for row in bundle["sources"] if row["url"] == advisory)
        def fields(manifest):
            return {f["locator"]: f["text"] for f in manifest["fragments"] if f["source_id"] == upstream["id"]}
        self.assertEqual(fields(bundle)["/publisher/login"], "fixture")
        self.assertEqual(fields(bundle)["/vulnerabilities/0/vulnerable_version_range"], "<= 1.9.9")
        self.assertEqual(fields(bundle)["/vulnerabilities/0/patched_versions"], "1.10.0")
        old = sources._assemble(self.folder, self.CVE, self.MODULE, bundle["sources"], bundle["gaps"],
                                format_version=sources.CNA_FORMAT)
        sources.write_json(self.folder / sources.MANIFEST, {"format": sources.CNA_FORMAT, **old})
        self.assertEqual(sources.load_sources(self.folder, self.CVE, self.MODULE), old)
        self.assertNotIn("/publisher/login", fields(old))

    def test_collector_preserves_and_revalidates_cited_build_header(self):
        advisory = "https://github.com/fixture/widget/security/advisories/" + self.GHSA
        api = "https://api.github.com/repos/fixture/widget/security-advisories/" + self.GHSA
        self.urls[sources._record_url(self.GHSA)]["references"] = [advisory]
        self.urls[sources._record_url(self.GO)]["affected"][0]["ecosystem_specific"] = {
            "imports": [{"path": self.MODULE + "/pkg"}]}
        self.urls[api] = {"ghsa_id":self.GHSA, "cve_id": self.CVE, "description":"Build tag in port.go.",
                          "vulnerabilities":[{"package":{"name":self.MODULE,"ecosystem":"go"},
                                              "vulnerable_version_range":"<= v1.0.0"}]}
        buf = BytesIO()
        with ZipFile(buf,"w") as z:
            z.writestr(self.MODULE + "@v1.0.0/pkg/port.go", "//go:build solaris\n\npackage pkg\n")
        url = "https://proxy.golang.org/" + self.MODULE + "/@v/v1.0.0.zip"
        with patch.object(sources, "_fetch", side_effect=lambda u: buf.getvalue() if u == url else self.fetch(u)):
            sources.collect_sources(self.CVE, self.MODULE, (), self.folder)
        verified = sources.load_sources(self.folder, self.CVE, self.MODULE)
        self.assertTrue(any(f["id"] == "build_scope_1.4" for f in verified["fragments"]))
        (self.folder / ".verification/build_scope_1.zip").write_bytes(b"tampered")
        with self.assertRaisesRegex(ValueError, "Invalid Go release archive"):
            sources.load_sources(self.folder, self.CVE, self.MODULE)

    def test_verified_replay_of_registry_and_direct_owner_metadata(self):
        result, urls = self.collect(aliases=("GO-2099-9999", self.GHSA.upper()))
        self.assertTrue(result["component_confirmed"])
        self.assertEqual(set(result["aliases"]), {self.GO, self.GHSA})
        self.assertIn(self.fix_api, urls)
        self.assertNotIn(self.unknown, urls)
        self.assertNotIn(self.foreign, urls)
        self.assertFalse(any("fixture-impostor" in url for url in urls))
        self.assertEqual(len(result["sources"]), 4)
        self.assertTrue(any(f["text"] == "Release maintenance change" for f in result["fragments"]))
        self.assertTrue(any(f["locator"] == "/affected/0/ranges" for f in result["fragments"]))
        with patch.object(sources, "_fetch", side_effect=AssertionError("unexpected HTTP call")):
            self.assertEqual(sources.load_sources(self.folder, self.CVE, self.MODULE), result)
            with self.assertRaisesRegex(ValueError, "target mismatch"):
                sources.load_sources(self.folder, self.CVE, self.MODULE + "/v2")

    def test_module_matched_advisory_can_link_renamed_repository(self):
        repository = "https://github.com/fixture/renamed"
        advisory = repository + "/security/advisories/" + self.GHSA
        api = "https://api.github.com/repos/fixture/renamed/security-advisories/" + self.GHSA
        unrelated = repository + "/issues/10"
        record = self.urls[sources._record_url(self.GHSA)]
        record.update(source_code_location=repository, repository_advisory_url=api,
                      references=[advisory, unrelated])
        self.urls[api] = dict(ghsa_id=self.GHSA, cve_id=self.CVE, publisher={"login": "fixture"})
        bundle, urls = self.collect()
        self.assertIn(api, urls)
        self.assertNotIn("https://api.github.com/repos/fixture/renamed/issues/10", urls)
        self.assertIn(advisory, [row["url"] for row in bundle["sources"]])
        self.assertEqual(sources.load_sources(self.folder, self.CVE, self.MODULE), bundle)

        original = self.folder / "originals" / (sources._source_id(self.GHSA) + ".json")
        record.pop("repository_advisory_url")
        original.write_bytes(json.dumps(record).encode())
        manifest = json.loads((self.folder / sources.MANIFEST).read_bytes())
        for row in manifest["sources"]:
            if row.get("record") == self.GHSA:
                row["sha256"] = sources.sha(original.read_bytes())
        sources.write_json(self.folder / sources.MANIFEST, manifest)
        with self.assertRaisesRegex(ValueError, "Developer link is not vouched for"):
            sources.load_sources(self.folder, self.CVE, self.MODULE)

    def test_cna_routines_require_exact_godb_import_and_revalidate_on_replay(self):
        target = self.MODULE + "/parser"
        neighbor = self.MODULE + "/nested/parser"
        def affected(package, routine):
            return {"packageName": package, "collectionURL": "https://pkg.go.dev",
                    "programRoutines": [{"name": routine}], "versions": [{"version": "1", "status": "affected"}]}
        self.urls[sources._record_url(self.CVE)]["containers"]["cna"]["affected"] = [
            affected(target, "Read"), affected(neighbor, "Other")]
        go = self.urls[sources._record_url(self.GO)]
        go["affected"][0]["ecosystem_specific"] = {"imports": [{"path": target}]}
        go["affected"].append({"package": {"ecosystem": "Go", "name": self.MODULE + "/nested"},
                               "ecosystem_specific": {"imports": [{"path": neighbor}]}})
        self.collect()
        manifest = json.loads((self.folder / sources.MANIFEST).read_bytes())
        self.assertEqual(manifest["format"], sources.FORMAT)
        routines = [f for f in manifest["fragments"] if f["locator"].endswith("/programRoutines")]
        self.assertEqual([f["locator"] for f in routines], ["/containers/cna/affected/0/programRoutines"])
        self.assertEqual(json.loads(routines[0]["text"]), [{"name": "Read"}])
        routines[0]["text"] = '[{"name":"Other"}]'
        routines[0]["sha256"] = sources.sha(routines[0]["text"].encode())
        sources.write_json(self.folder / sources.MANIFEST, manifest)
        with self.assertRaisesRegex(ValueError, "matches the cited originals"):
            sources.load_sources(self.folder, self.CVE, self.MODULE)
        previous = sources._assemble(self.folder, self.CVE, self.MODULE, manifest["sources"], manifest["gaps"],
                                     format_version=sources.FIX_FORMAT)
        self.assertFalse(any(f["locator"].endswith("/programRoutines") for f in previous["fragments"]))
        archived = {"format": sources.FIX_FORMAT, **previous}
        sources.write_json(self.folder / sources.MANIFEST, archived)
        self.assertEqual(sources.load_sources(self.folder, self.CVE, self.MODULE), previous)

    def test_offline_fix_and_regression_replay_binds_observations_to_the_primary_response(self):
        api = self.fix_api.replace("/git/commits/", "/commits/")
        private_input = "opaque-test-fixture-value"
        self.urls[api] = {
            "sha": self.REV, "html_url": self.fix, "files": [
                {"filename": "widget.go", "sha": "d" * 40,
                 "patch": "@@ -8,0 +8,2 @@ func Read()\n+}\n+const cacheLimit = 1"},
                {"filename": "widget_test.go", "sha": "b" * 40, "patch": "\n".join((
                    "@@ -20,0 +21,9 @@", "+func TestNormalize(t *testing.T) {",
                    f'+    got := widget.Normalize("{private_input}")',
                    "+    if got != tc.expected {", "+        t.Fatal(got)", "+    }",
                    "+    if another != setting {", "+        t.Log(another)", "+    }", "+}"))}]}
        bundle, urls = self.collect()
        self.assertIn(api, urls)
        self.assertNotIn(private_input, json.dumps(bundle))
        projected = self.folder / "originals/fix_upstream_1.json"
        snapshot = json.loads(projected.read_bytes())
        self.assertNotIn(private_input, projected.read_text(encoding="utf-8"))
        primary = self.folder / ".verification/fix_upstream_1.json"
        self.assertEqual(snapshot["response_sha256"], sources.sha(primary.read_bytes()))
        self.assertEqual(snapshot["files"][0]["observations"], [
            {"line": 9, "kind": "integer_constant", "name": "cacheLimit", "value": 1}])
        observed = snapshot["files"][1]["observations"]
        self.assertEqual(observed, [
            {"line": 22, "in": "TestNormalize", "kind": "test_result", "variable": "got", "call": "widget.Normalize"},
            {"line": 23, "in": "TestNormalize", "kind": "test_expects_equal", "left": "got", "right": "tc.expected"}])
        with patch.object(sources, "_fetch", side_effect=AssertionError("unexpected HTTP")):
            self.assertEqual(sources.load_sources(self.folder, self.CVE, self.MODULE), bundle)
            observed[1]["right"] = "differentExpectation"
            sources.write_json(projected, snapshot)
            manifest = self.folder / sources.MANIFEST
            edited = json.loads(manifest.read_bytes())
            row = next(s for s in edited["sources"] if s["id"] == "fix_upstream_1")
            row["sha256"] = sources.sha(projected.read_bytes())
            fragment = next(f for f in edited["fragments"]
                            if f["source_id"] == row["id"] and f["locator"] == "/files/1/observations/1")
            fragment["text"] = json.dumps(observed[1], sort_keys=True)
            fragment["sha256"] = sources.sha(fragment["text"].encode())
            sources.write_json(manifest, edited)
            with self.assertRaisesRegex(ValueError, "verified upstream response"):
                sources.load_sources(self.folder, self.CVE, self.MODULE)
            observed[1]["right"] = "tc.expected"
            snapshot["files"][0]["observations"][0]["value"] = True
            sources.write_json(projected, snapshot)
            row["sha256"] = sources.sha(projected.read_bytes())
            sources.write_json(manifest, edited)
            with self.assertRaisesRegex(ValueError, "verified upstream response"):
                sources.load_sources(self.folder, self.CVE, self.MODULE)
        with self.assertRaisesRegex(ValueError, "official repository"):
            commit_projection(self.urls[api], primary.read_bytes(), "github.com/fixture/other", self.REV)

    def test_string_output_assertion_requires_immediate_failure_and_format_seven(self):
        doc = {"sha": self.REV, "html_url": self.fix, "files": [{
            "filename": "widget_test.go", "sha": "d" * 40, "patch": "\n".join((
                "@@ -0,0 +1,8 @@", "+func TestOutput(t *testing.T) {", "+  if buf.String() != want {",
                "+    t.Error(want)", "+  }", "+  if other.String() != want {", "+    t.Log(want)", "+  }", "+}"))
        }]}
        args = (doc, json.dumps(doc).encode(), "github.com/fixture/widget", self.REV)
        options = dict(include_header_context=True, include_result_context=True, include_fix_references=True,
                       include_contract=True, include_field_guards=True)
        self.assertEqual(commit_projection(*args, **options)["files"], [])
        current = commit_projection(*args, **options, include_output_assertions=True)
        self.assertEqual(current["format"], "postsca-go-fix-excerpts/7")
        self.assertEqual(current["files"][0]["observations"], [
            {"line": 2, "in": "TestOutput", "kind": "test_expects_equal", "left": "buf.String()", "right": "want"}])

    def test_commit_excerpt_is_replayed_from_a_bounded_metadata_location(self):
        doc = {"sha": self.REV, "html_url": self.fix, "files": [], "commit": {
            "message": "Adjust widget accounting.\n\nRetain unrelated context. The previous implementation\nvisited every entry. Final context."}}
        args = (doc, json.dumps(doc).encode(), "github.com/fixture/widget", self.REV)
        options = dict(include_header_context=True, include_result_context=True, include_fix_references=True,
                       include_contract=True, include_field_guards=True, include_output_assertions=True)
        self.assertNotIn("commit_excerpt", commit_projection(*args, **options))
        loc = {"paragraph": 1, "sentence": 1, "start_word": 3, "end_word": 6}
        result = commit_projection(*args, **options, message_sentence=loc)
        self.assertEqual(result["commit_excerpt"], {"location": loc, "text": "visited every entry."})
        self.assertEqual(result["format"], "postsca-go-fix-excerpts/8")
        for bad in ({"paragraph": True, "sentence": 0}, {**loc, "end_word": 7}, {**loc, "start_word": 6}):
            with self.assertRaises(ValueError):
                commit_projection(*args, **options, message_sentence=bad)

    def test_fix_header_context_distinguishes_method_and_function_without_copying_code(self):
        doc = {"sha": self.REV, "html_url": self.fix, "files": [
            {"filename": "widget.go", "sha": "a" * 40, "patch":
                "@@ -1,1 +9,1 @@ func (p *Policy) Normalize(data string)\n+return data\n"
                "@@ -12,1 +20,1 @@ func Normalize(data string)\n+return data\n"
                "@@ -42,1 +50,1 @@ // hypothetical func NotCode()\n+return data"}]}
        raw = json.dumps(doc).encode()
        legacy = commit_projection(doc, raw, "github.com/fixture/widget", self.REV)
        self.assertEqual(legacy["files"], [])
        new = commit_projection(doc, raw, "github.com/fixture/widget", self.REV, include_header_context=True)
        self.assertEqual(new["files"][0]["hunk_context"], [
            {"function": "Normalize", "receiver_spelling": "*Policy", "hunk_start_line": 9},
            {"function": "Normalize", "hunk_start_line": 20}])
        self.assertNotIn("return data", json.dumps(new))
        self.assertEqual(sources.projection_pointers(new),
                         ["/files/0/path", "/files/0/hunk_context/0", "/files/0/hunk_context/1"])

    def test_fix_assertion_binds_only_the_immediately_tested_result(self):
        patch = ("@@ -1 +1,9 @@ func TestCondition(t *testing.T) {\n"
                 "+ _, err := Open(options)\n+ if err == nil {\n+ t.Fatal(err)\n+ }\n"
                 "+ err = Other(options)\n+ err = replacement\n+ if err == nil {\n+ t.Fatal(err)\n+ }")
        repo = "github.com/fixture/widget"
        doc = {"sha": self.REV, "html_url": f"https://{repo}/commit/{self.REV}",
               "files": [{"filename": "check_test.go", "sha": "b" * 40, "patch": patch}]}
        raw = json.dumps(doc).encode()
        old = commit_projection(doc, raw, repo, self.REV, include_header_context=True)
        new = commit_projection(doc, raw, repo, self.REV, include_header_context=True, include_result_context=True)
        self.assertEqual(old["files"][0]["observations"], [])
        self.assertEqual(new["files"][0]["observations"], [{"kind": "test_call_expects_non_nil_result",
                         "in": "TestCondition", "line": 2, "call_line": 1, "call": "Open", "variable": "err",
                         "result_position": 2}])
        self.assertNotIn("options", json.dumps(new))
        doc["commit"] = {"message": "Cross-reference CVE-2000-2222\n\nFixes CVE-2000-3333\nFixes org/repo#4\n"}
        references = commit_projection(doc, json.dumps(doc).encode(), repo, self.REV, include_header_context=True,
                                       include_result_context=True, include_fix_references=True)
        self.assertEqual(references["fixes"], ["CVE-2000-3333", "org/repo#4"])
        self.assertIn("/fixes/1", sources.projection_pointers(references))

    def test_fix_contract_facts_preserve_the_flag_and_the_return_value_actually_checked(self):
        sample = ['@@ -1 +1,12 @@', ' func NewConfig() Config {', ' }',
                  ' func (r *registry) Add(key Key) error {', '+ if key.NeedApproval {',
                  '+ return errors.New("omitted details")', '+ }',
                  ' value, err = cfg.Confirm(request)', ' }',
                  '+ if err == nil && value != nil && value.Options != nil {',
                  '+ if option := value.Options[policyField]; option != "" {',
                  '+ if err := checkTarget(ctx.Remote(), option); err != nil {']
        repo = "github.com/fixture/widget"
        def observations(lines):
            doc = {"sha": self.REV, "html_url": f"https://{repo}/commit/{self.REV}",
                   "files": [{"filename": "policy.go", "sha": "b" * 40, "patch": "\n".join(lines)}]}
            result = commit_projection(doc, json.dumps(doc).encode(), repo, self.REV, include_header_context=True,
                                       include_result_context=True, include_fix_references=True, include_contract=True)
            self.assertNotIn("omitted details", json.dumps(result))
            return result["files"][0]["observations"]
        items = observations(sample)
        self.assertIn("func NewConfig() Config", [o.get("declaration") for o in items])
        self.assertEqual([o["flag"] for o in items if o["kind"] == "config_guard_returns_error"], ["key.NeedApproval"])
        relation, = [o for o in items if o["kind"] == "returned_field_validation"]
        self.assertEqual((relation["result_of"], relation["field"], relation["checked_by"]),
                         ("cfg.Confirm", "Options", "checkTarget"))
        sample[-1] = sample[-1].replace("option)", "unrelated)")
        self.assertNotIn("returned_field_validation", [o["kind"] for o in observations(sample)])

    def test_older_source_formats_replay_without_enabling_fix_projections(self):
        self.urls[self.fix_api]["message"] = "Release change\n```go\np.Normalize(input)\n```"
        self.collect()
        mf = self.folder / sources.MANIFEST
        doc = json.loads(mf.read_bytes())
        doc["format"] = sources.RELEASE_FORMAT
        sources.write_json(mf, doc)
        previous = sources.load_sources(self.folder, self.CVE, self.MODULE)
        self.assertIn("p.Normalize", [f["text"] for f in previous["fragments"]])

    def test_nil_guard_is_an_opt_in_attributed_fix_projection(self):
        repo = "github.com/fixture/widget"
        patch = ('@@ -10 +10,5 @@ func (w *Widget) Check() error\n'
                 '+ if w.Filter == nil {\n+ return errors.New("private detail")\n+ }\n'
                 '+ if w.Spare == nil {\n+ w.Reset()\n+ }\n'
                 '+ if len(w.Code) != widget.FieldSize {\n+ return nil, fmt.Errorf("private detail")\n+ }')
        doc = {"sha": self.REV, "html_url": self.fix,
               "files": [{"filename": "widget.go", "sha": "a" * 40, "patch": patch}]}
        raw = json.dumps(doc).encode()
        switches = ["include_header_context", "include_result_context", "include_fix_references",
                    "include_contract", "include_field_guards"]
        for version in range(1, 7):
            with self.subTest(version=version):
                result = commit_projection(doc, raw, repo, self.REV, **dict.fromkeys(switches[:version-1], True))
                self.assertEqual(result["format"], f"postsca-go-fix-excerpts/{version}")
                observations = result["files"][0]["observations"]
                guards = [o for o in observations if o["kind"] == "nil_field_guard_returns_error"]
                self.assertEqual(guards, [{"kind":"nil_field_guard_returns_error", "line":10,
                    "return_line":11, "in":"Check", "flag":"w.Filter"}] if version == 6 else [])
                sizes = [o for o in observations if o["kind"] == "field_size_guard_returns_error"]
                self.assertEqual(sizes, [{"kind":"field_size_guard_returns_error", "line":16,
                    "return_line":17, "in":"Check", "field":"w.Code", "expected_size":"widget.FieldSize"}]
                    if version == 6 else [])
                self.assertNotIn("private detail", json.dumps(result))

    def test_same_cve_in_another_module_does_not_confirm_target_or_upstream(self):
        result, urls = self.collect(self.MODULE + "-fork")
        self.assertFalse(result["component_confirmed"])
        self.assertNotIn(self.fix_api, urls)
        self.assertEqual(result["aliases"], [])
        self.assertTrue(any("exact Go module" in text for text in result["gaps"]))

    def test_rejected_cve_persists_official_status_despite_stale_go_record(self):
        record = self.urls[sources._record_url(self.CVE)]
        record["cveMetadata"]["state"] = "REJECTED"
        record["containers"]["cna"] = {"rejectedReasons": [{"lang": "en", "value": "Duplicate assignment"}]}
        result, _ = self.collect()
        self.assertTrue(result["component_confirmed"])
        self.assertTrue(result["cve_rejected"])
        self.assertTrue(any(item["text"] == "REJECTED" for item in result["fragments"]))
        self.assertEqual(sources.load_sources(self.folder, self.CVE, self.MODULE), result)

    def test_tampering_with_fragment_reference_hashes_and_extra_model_context(self):
        result, _ = self.collect()
        manifest = self.folder / sources.MANIFEST
        original = manifest.read_bytes()
        for change in ("fragment", "alias", "developer", "extra", "original"):
            with self.subTest(change=change):
                doc = json.loads(original)
                if change == "fragment":
                    doc["fragments"][0]["text"] = "unattributed quotation"
                    doc["fragments"][0]["sha256"] = sources.sha(doc["fragments"][0]["text"].encode())
                elif change == "alias":
                    doc["aliases"].append("GO-2099-1111")
                elif change == "developer":
                    doc["sources"][-1]["url"] = self.fix[:-1] + "f"
                    doc["sources"][-1]["fetch_url"] = self.fix_api[:-1] + "f"
                elif change == "extra":
                    doc["sources"][0]["additional_context"] = "unverified content"
                else:
                    (self.folder / result["sources"][0]["path"]).write_bytes(b"{}")
                manifest.write_text(json.dumps(doc), encoding="utf-8")
                with self.assertRaises(ValueError):
                    sources.load_sources(self.folder, self.CVE, self.MODULE)

    def test_resolve_alias_requires_unique_official_cve(self):
        with patch.object(sources, "_fetch", side_effect=self.fetch):
            self.assertEqual(sources.resolve_cve_alias(self.GHSA.lower()), self.CVE)
            self.assertEqual(sources.resolve_cve_alias(self.GO), self.CVE)
            self.urls[sources._record_url(self.GO)]["aliases"].append("CVE-2099-11111")
            with self.assertRaisesRegex(ValueError, "unique CVE"):
                sources.resolve_cve_alias(self.GO)

    def test_fenced_go_call_names_replay_without_arguments_or_changing_legacy_sources(self):
        message = ("Публичный пример.\n```go\np := widget.NewPolicy()\n"
                   "out := p.Clean(`example data`)\n```\n"
                   "```go\ntext := `multiline\nf.Ignored()\n`\n```\n")
        self.urls[self.fix_api]["message"] = message
        bundle, _ = self.collect()
        mentions = [f for f in bundle["fragments"] if "#char=" in f["locator"]]
        self.assertEqual([f["text"] for f in mentions], ["widget.NewPolicy", "p.Clean"])
        for frag in mentions:
            lo, hi = map(int, frag["locator"].split("#char=")[1].split(","))
            self.assertEqual(message[lo:hi], frag["text"])
        self.assertEqual(sources.load_sources(self.folder, self.CVE, self.MODULE), bundle)
        manifest = self.folder / sources.MANIFEST
        doc = json.loads(manifest.read_bytes())
        doc["fragments"][-1]["locator"] = "/message#char=0,7"
        manifest.write_text(json.dumps(doc), encoding="utf-8")
        with self.assertRaisesRegex(ValueError, "cited originals"):
            sources.load_sources(self.folder, self.CVE, self.MODULE)
        doc["format"] = sources.LEGACY_FORMAT
        doc["fragments"] = [f for f in doc["fragments"] if "#char=" not in f["locator"]]
        manifest.write_text(json.dumps(doc), encoding="utf-8")
        self.assertEqual(sources.load_sources(self.folder, self.CVE, self.MODULE)["fragments"], doc["fragments"])

    def test_first_party_release_can_replay_from_the_pinned_archive_of_the_exact_godb_import(self):
        module = "golang.org/x/net"
        version = "v0.0.0-20210726213435-c6fcb2dbf985"
        package = module + "/html"
        affected = self.urls[sources._record_url(self.GO)]["affected"][0]
        affected["package"]["name"] = module
        affected["ecosystem_specific"] = {"imports": [{"path": package}]}
        bundle, _ = self.collect(component=module)
        declarations = sources.release_declarations(module, version, ["Render"], package_path=package)
        file = self.folder / "originals/go_release.json"
        sources.write_json(file, declarations)
        stamp = bundle["sources"][0]["retrieved_at"]
        url = f"https://proxy.golang.org/{module}/@v/{version}.zip"
        row = {"id": "go_release", "revision": version, "kind": "documentation",
               "url": url, "fetch_url": url, "path": "originals/go_release.json",
               "sha256": sources.sha(file.read_bytes()), "retrieved_at": stamp, "retrieved_on": stamp[:10]}

        def assemble():
            return sources._assemble(self.folder, self.CVE, module, [*bundle["sources"], row], bundle["gaps"])

        checked = assemble()
        sources.write_json(self.folder / sources.MANIFEST, {"format": sources.FORMAT, **checked})
        self.assertEqual(sources.load_sources(self.folder, self.CVE, module), checked)
        row["url"] = f"https://github.com/golang/net/tree/{version}"
        with self.assertRaisesRegex(ValueError, "registry-confirmed"):
            assemble()
        row["url"] = url
        sources.write_json(file, {**declarations, "package_path": module + "/html/atom"})
        row["sha256"] = sources.sha(file.read_bytes())
        with self.assertRaisesRegex(ValueError, "registry-confirmed"):
            assemble()
        sources.write_json(file, {**declarations, "declarations": []})
        row["sha256"] = sources.sha(file.read_bytes())
        with self.assertRaisesRegex(ValueError, "pinned developer release"):
            assemble()

    def test_release_declarations_require_pinned_bytes_and_the_registry_repository(self):
        module, version = "github.com/microcosm-cc/bluemonday", "v1.0.15"
        self.urls[self.fix_api]["message"] = "Release notice"
        self.urls[sources._record_url(self.GO)]["affected"][0]["package"]["name"] = module
        ghsa = self.urls[sources._record_url(self.GHSA)]
        ghsa["vulnerabilities"][0]["package"]["name"] = module
        ghsa["source_code_location"] = f"https://{module}"
        bundle, _ = self.collect(component=module)
        declarations = sources.release_declarations(module, version, ["Sanitize", "NewPolicy"])
        self.assertEqual(declarations["go_sum"], "h1:J4uN+qPng9rvkBZBoBb8YGR+ijuklIMpSOZZLjYpbeY=")
        self.assertEqual(len(declarations["declarations"]), 5)
        file = self.folder / "originals/go_release.json"
        sources.write_json(file, declarations)
        date = bundle["sources"][0]["retrieved_at"]
        release = {"id": "go_release", "revision": version, "kind": "documentation",
                   "url": f"https://{module}/tree/{version}",
                   "fetch_url": f"https://proxy.golang.org/{module}/@v/{version}.zip",
                   "path": "originals/go_release.json", "sha256": sources.sha(file.read_bytes()),
                   "retrieved_at": date, "retrieved_on": date[:10]}
        rows = [*bundle["sources"], release]
        assembled = sources._assemble(self.folder, self.CVE, module, rows, bundle["gaps"])
        sources.write_json(self.folder / sources.MANIFEST, {"format": sources.FORMAT, **assembled})
        self.assertEqual(sources.load_sources(self.folder, self.CVE, module), assembled)
        indexed = sources.release_declarations(module, version, ["Sanitize", "NewPolicy"], include_calls=True,
                                               identifiers=["sanitize", "sanitizeWithBuff"])
        inventory = indexed["identifier_index"]
        self.assertEqual(len(inventory["files"]), 7)
        self.assertEqual([(row["file"], row["line"]) for row in inventory["occurrences"]],
                         [("sanitize.go", n) for n in (65, 79, 88, 95, 221, 223, 237)])
        sources.write_json(file, indexed)
        release["sha256"] = sources.sha(file.read_bytes())
        with_index = sources._assemble(self.folder, self.CVE, module, rows, bundle["gaps"])
        self.assertIn("/identifier_index", [f["locator"] for f in with_index["fragments"]])
        compact = sources.release_declarations(module, version, ["Sanitize", "NewPolicy"], include_calls=True,
                                               identifiers=inventory["identifiers"], compact_identifiers=True)
        positions = compact["identifier_index"]["locations"]
        expected = sorted((r["name"], r["file"], r["line"]) for r in inventory["occurrences"])
        self.assertEqual(expected, sorted((name, path, line) for name, files in positions.items()
                                         for path, lines in files.items() for line in lines))
        sources.write_json(file, compact)
        release["sha256"] = sources.sha(file.read_bytes())
        checked = sources._assemble(self.folder, self.CVE, module, rows, bundle["gaps"])
        self.assertIn("/identifier_index", [f["locator"] for f in checked["fragments"]])
        positions["sanitize"]["sanitize.go"].pop()
        sources.write_json(file, compact)
        release["sha256"] = sources.sha(file.read_bytes())
        with self.assertRaisesRegex(ValueError, "pinned developer release"):
            sources._assemble(self.folder, self.CVE, module, rows, bundle["gaps"])
        inventory["occurrences"].pop()
        sources.write_json(file, indexed)
        release["sha256"] = sources.sha(file.read_bytes())
        with self.assertRaisesRegex(ValueError, "pinned developer release"):
            sources._assemble(self.folder, self.CVE, module, rows, bundle["gaps"])
        sources.write_json(file, {**declarations, "declarations": []})
        release["sha256"] = sources.sha(file.read_bytes())
        with self.assertRaisesRegex(ValueError, "pinned developer release"):
            sources._assemble(self.folder, self.CVE, module, rows, bundle["gaps"])
        with self.assertRaisesRegex(ValueError, "official source repository"):
            sources._assemble(self.folder, self.CVE, module, [r for r in rows if r.get("record") != self.GHSA], [])
        for malformed in ([], {}, {"families": "../outside"}):
            with self.subTest(malformed=malformed):
                sources.write_json(file, malformed)
                release["sha256"] = sources.sha(file.read_bytes())
                with self.assertRaisesRegex(ValueError, "families array"):
                    sources._assemble(self.folder, self.CVE, module, rows, [])

    def test_pinned_release_excerpt_selects_the_exact_subpackage(self):
        module = "golang.org/x/crypto"
        version = "v0.0.0-20210711020723-a769d52b0f97"
        excerpt = sources.release_declarations(module, version, ["AddHostKey"], package_path=module + "/ssh")
        self.assertEqual(excerpt["package_path"], module + "/ssh")
        self.assertEqual([(d["file"], d["declaration"]) for d in excerpt["declarations"]],
                         [("ssh/server.go", "func (s *ServerConfig) AddHostKey(key Signer)")])
        for path in (module + "/ssh/..", module + "/ssh\\proxy", module + "-other/ssh"):
            with self.subTest(path=path), self.assertRaisesRegex(ValueError, "package"):
                sources.release_declarations(module, version, ["AddHostKey"], package_path=path)

    def test_explicit_root_package_uses_only_its_pinned_source_files(self):
        module = "google.golang.org/grpc"
        release = sources.release_declarations(module, "v1.76.0", ["NewServer"], package_path=module,
                                              identifiers=["chainUnaryServerInterceptors"])
        self.assertEqual(release["package_path"], module)
        self.assertEqual(release["go_sum"], "h1:UnVkv1+uMLYXoIz6o7chp59WfQUYA2ex/BXQ9rHZu7A=")
        self.assertTrue(all("/" not in row["file"] for row in release["identifier_index"]["files"]))
        self.assertTrue(any(row["file"] == "server.go" for row in release["declarations"]))

    def test_direct_method_returns_require_the_right_field_and_the_whole_return_expression(self):
        code = ("type Wrapper struct {\n  inner *Policy\n}\n"
                "func (p *Policy) Check() int {\n return 1\n}\n"
                "func (w *Wrapper) Normalize() int {\n return w.inner.Check()\n}\n")
        expected, = _direct_return_calls("policy.go", code, ["Normalize"], ["Check"])
        self.assertEqual((expected["receiver_type"], expected["receiver_field"], expected["target_receiver_type"]),
                         ("*Wrapper", "inner", "*Policy"))
        for changed in (code.replace("inner *Policy", "inner *Unknown"),
                        code.replace("w.inner.Check()\n", "w.inner.Check() + 1\n")):
            self.assertEqual(_direct_return_calls("policy.go", changed, ["Normalize"], ["Check"]), [])

    def test_go_publication_requires_an_official_commit_and_registry_cited_version(self):
        module = "golang.org/x/crypto"
        revision = "a" * 40
        pseudo = "v0.0.0-20200102030405-" + revision[:12]
        tags = [{"locator": "/vulnerabilities/0/first_patched_version", "text": pseudo.lstrip("v")}]
        upstream = {"change": ("github.com/golang/crypto", revision)}
        data = {"Version": pseudo, "Time": "2020-01-02T03:04:05Z",
                "Origin": {"VCS": "git", "URL": "https://go.googlesource.com/crypto", "Hash": revision}}
        url = f"https://proxy.golang.org/{module}/@v/{pseudo}.info"
        result, pointers = sources._published_revision(data, module, url, upstream, tags)
        self.assertEqual(result, revision)
        self.assertIn("/Origin/Hash", pointers)
        for change, source, cited in (({"Time": "2020-01-02T03:04:06Z"}, upstream, tags),
                                      ({}, {}, tags), ({}, upstream, []),
                                      ({"Origin": {**data["Origin"], "URL": "https://github.com/some/fork"}}, upstream, tags)):
            with self.subTest(change=change, source=source, cited=cited), self.assertRaises(ValueError):
                sources._published_revision({**data, **change}, module, url, source, cited)

    def test_separate_godb_context_requires_an_explicit_exact_target_and_module(self):
        later = "GO-2023-1234"
        doc = {"id": later, "aliases": ["CVE-2023-12345"], "details": f"Extends the fix for {self.CVE}.",
               "affected": [{"package": {"ecosystem": "Go", "name": self.MODULE},
                             "ranges": [{"type": "SEMVER", "events": [{"fixed": "9.0.0"}]}]}],
               "references": [{"type": "REPORT", "url": "https://go.dev/issue/123456"}]}
        points, issues = sources._related_go_record(doc, later, self.CVE, self.MODULE)
        self.assertEqual(points, ["/id", "/details", "/affected/0/package"])
        self.assertEqual(issues, {"https://go.dev/issue/123456"})
        for change, module in (({"details": "A different advisory."}, self.MODULE),
                               ({"details": self.CVE + "1"}, self.MODULE),
                               ({"aliases": [self.CVE]}, self.MODULE),
                               ({}, self.MODULE + "/wrong")):
            with self.subTest(change=change,module=module), self.assertRaises(ValueError):
                sources._related_go_record({**doc, **change}, later, self.CVE, module)

    def test_release_delegation_cites_only_a_possible_call_on_the_same_receiver(self):
        code = """package fixture
func (p *Policy) Clean(other *Policy) int {
    // return p.cleanComment()
    _ = `
return p.cleanText()
`
    if enabled { return other.cleanOther() }
    if disabled { return 0 }
    return p.cleanCore()
}
func (p *Policy) CleanShadow(other *Policy) int {
    if enabled {
        p := other
        return p.cleanOther()
    }
    return 0
}
func (p *Policy) CleanEscaped() int {
    replace(&(p))
    return p.cleanOther()
}
"""
        _, calls = _api_excerpts("fixture.go", code, ["Clean"], True)
        self.assertEqual(calls, [{"file": "fixture.go", "line": 9, "receiver_type": "*Policy",
                                  "caller": "Clean", "callee": "cleanCore"}])

    def test_standalone_go_without_aliases_uses_only_its_primary_record(self):
        go_record = self.urls[sources._record_url(self.GO)]
        del go_record["aliases"]
        go_record.update(summary="Published maintenance notice", details="Only the legacy package is affected.",
                         references=[])
        go_record["affected"][0]["ecosystem_specific"] = {"imports": [{"path": self.MODULE + "/legacy"}]}
        go_record["affected"].append({"package": {"ecosystem": "Go", "name": self.MODULE + "/other"},
                                     "ecosystem_specific": {"imports": [{"path": self.MODULE + "/other/private"}]}})
        with patch.object(sources, "_fetch", side_effect=self.fetch) as network:
            self.assertEqual(sources.resolve_cve_alias(self.GO, self.MODULE), self.GO)
            bundle = sources.collect_sources(self.GO, self.MODULE, [self.CVE, self.GHSA], self.folder)
            self.assertEqual({row.args[0] for row in network.call_args_list}, {sources._record_url(self.GO)})
        self.assertEqual(bundle["target"], {"id": self.GO, "ecosystem": "Go", "component": self.MODULE})
        self.assertTrue(bundle["component_confirmed"])
        self.assertFalse(bundle["aliases"])
        fragments = {f["locator"]: f["text"] for f in bundle["fragments"]}
        self.assertEqual(fragments["/affected/0/ecosystem_specific/imports/0/path"], self.MODULE + "/legacy")
        self.assertFalse(any(p.startswith("/affected/1/") for p in fragments))
        self.assertTrue({"/id", "/summary", "/details", "/affected/0/ranges"} <= fragments.keys())
        with patch.object(sources, "_fetch", side_effect=AssertionError("unexpected network")):
            self.assertEqual(sources.load_sources(self.folder, self.GO, self.MODULE), bundle)
            with self.assertRaisesRegex(ValueError, "target mismatch"):
                sources.load_sources(self.folder, self.CVE, self.MODULE)

    def test_standalone_ghsa_and_its_go_alias_agree_for_the_exact_component(self):
        github = self.urls[sources._record_url(self.GHSA)]
        github["cve_id"] = None
        go = self.urls[sources._record_url(self.GO)]
        go["aliases"] = [self.GHSA]
        self.urls[sources.GO_INDEX] = [{"id": self.GO, "aliases": [self.GHSA]}]
        with patch.object(sources, "_fetch", side_effect=self.fetch) as network:
            self.assertEqual(sources.resolve_cve_alias(self.GHSA.upper(), self.MODULE), self.GHSA)
            self.assertEqual(sources.resolve_cve_alias(self.GO, self.MODULE), self.GHSA)
            bundle = sources.collect_sources(self.GHSA.upper(), self.MODULE, [], self.folder)
            self.assertFalse(any(row.args[0].startswith(sources.CVE_API) or "?cve_id=" in row.args[0]
                                 for row in network.call_args_list))
            self.assertEqual(bundle["target"]["id"], self.GHSA)
            self.assertEqual(bundle["aliases"], [self.GO])
            self.assertTrue(bundle["component_confirmed"])
            self.assertEqual(bundle, sources.load_sources(self.folder, self.GHSA.upper(), self.MODULE))
            with self.assertRaisesRegex(ValueError, "exact .*module"):
                sources.resolve_cve_alias(self.GO, self.MODULE + "/different")
            github["cve_id"] = self.CVE
            self.assertEqual(sources.resolve_cve_alias(self.GO, self.MODULE), self.CVE)

    def test_native_primary_withdrawal_cannot_be_overruled_by_matching_secondary(self):
        github = self.urls[sources._record_url(self.GHSA)]
        github.update(cve_id=None, withdrawn_at="2025-05-01T00:00:00Z")
        self.urls[sources._record_url(self.GO)]["aliases"] = [self.GHSA]
        with patch.object(sources, "_fetch", side_effect=self.fetch):
            bundle = sources.collect_sources(self.GHSA, self.MODULE, [self.GO], self.folder)
            with self.assertRaisesRegex(ValueError, "Unusable GHSA"):
                sources.resolve_cve_alias(self.GO, self.MODULE)
        self.assertFalse(bundle["component_confirmed"])
        self.assertFalse(bundle["aliases"])
        self.assertEqual(bundle, sources.load_sources(self.folder, self.GHSA, self.MODULE))

    def test_vanity_and_go_project_reference_provenance(self):
        self.assertEqual(sources._repo("gopkg.in/yaml.v2"), "github.com/go-yaml/yaml")
        self.assertEqual(sources._repo("gopkg.in/example/tool.v1"), "github.com/example/tool")
        self.assertEqual(sources._repo("golang.org/x/net/v2"), "github.com/golang/net")
        url = "https://go.googlesource.com/net/+/" + self.REV
        self.assertEqual(sources._developer(url, set(), "golang.org/x/net"),
                         (url + "?format=JSON", "fix", self.REV))
        self.assertIsNone(sources._developer(url, set(), "golang.org/x/tools"))
        self.assertIsNone(sources._developer("https://go.dev/cl/123", set(), self.MODULE))
        with self.assertRaises(ValueError):
            sources._developer_fields("https://go-review.googlesource.com/changes/123",
                                     {"_number": 123, "project": "net"}, None, self.CVE, "stdlib")
        for hostile in (self.fix.replace("github.com/", "github.com@other.example/"),
                        self.fix + "?redirect=https://other.example", self.fix.replace("fixture/", "fixture/../")):
            self.assertIsNone(sources._developer(hostile, {"github.com/fixture/widget"}, self.MODULE))
        handler = sources._NoRedirect()
        self.assertIsNone(handler.redirect_request(None, None, 302, "", {}, "http://127.0.0.1"))

    def test_ghsa_repo_metadata_must_attest_the_vanity_component(self):
        module = "example.org/other/component"
        ghsa = self.urls[sources._record_url(self.GHSA)]
        ghsa.update(source_code_location="https://github.com/fixture/widget", references=[self.fix])
        ghsa["vulnerabilities"][0]["package"]["name"] = module
        result, urls = self.collect(module)
        self.assertTrue(result["component_confirmed"])
        self.assertIn(self.fix_api, urls)

