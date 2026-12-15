package main

import (
	"encoding/base64"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"

	"example.org/postsca-go-analyzer/internal/program"
	"example.org/postsca-go-analyzer/internal/protocol"
)

func parserExchange(t *testing.T) (wireObject, wireObject, *wireSnapshot) {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join("..", "..", "tests", "fixtures", "parser-class-contract", "exchange.json"))
	if err != nil {
		t.Fatal(err)
	}
	var pair wireObject
	if err = json.Unmarshal(raw, &pair); err != nil {
		t.Fatal(err)
	}
	req, res := wireMap(pair["request"]), wireMap(pair["response"])
	var receipt protocol.ParserDependency
	proof := wireMap(wireMap(res["basis"])["parser_class"])
	raw, _ = json.Marshal(proof["dependency"])
	if err = json.Unmarshal(raw, &receipt); err != nil {
		t.Fatal(err)
	}
	snapshot := &wireSnapshot{program: &program.Session{ParserClasses: true, HTTPPaths: true}, parserReceipts: map[string]protocol.ParserDependency{wireText(proof["model_id"]): receipt}}
	return req, res, snapshot
}

func TestSharedParserClassProofCorrelation(t *testing.T) {
	contract, err := readContract(filepath.Join("..", "schemas"))
	if err != nil {
		t.Fatal(err)
	}
	req, res, snapshot := parserExchange(t)
	if err = contract.validateParserResult(req, res, snapshot); err != nil {
		t.Fatal(err)
	}
	if err = contract.validateParserResult(req, res, nil); err == nil {
		t.Fatal("unnegotiated proof accepted")
	}
	mutate := []struct {
		name string
		f    func(wireObject, wireObject, wireObject, *wireSnapshot)
	}{
		{"model-id", func(q, r, p wireObject, s *wireSnapshot) { p["model_id"] = "unknown" }},
		{"model-hash", func(q, r, p wireObject, s *wireSnapshot) {
			p["model_sha256"] = "0000000000000000000000000000000000000000000000000000000000000000"
		}},
		{"source-fragment", func(q, r, p wireObject, s *wireSnapshot) {
			wireMap(wireItems(p["model_sources"])[0])["fragment"] = "unknown"
		}},
		{"source-file", func(q, r, p wireObject, s *wireSnapshot) {
			wireMap(wireItems(p["model_sources"])[0])["path"] = "other-file"
		}},
		{"dependency", func(q, r, p wireObject, s *wireSnapshot) { wireMap(p["dependency"])["version"] = "v2.2.8" }},
		{"snapshot-receipt", func(q, r, p wireObject, s *wireSnapshot) {
			key := wireText(p["model_id"])
			d := s.parserReceipts[key]
			d.Version = "v2.2.8"
			s.parserReceipts[key] = d
		}},
		{"wrong-symbol", func(q, r, p wireObject, s *wireSnapshot) {
			wireMap(wireMap(wireItems(q["bindings"])[0])["selector"])["names"] = []any{"Other"}
		}},
		{"wrong-module", func(q, r, p wireObject, s *wireSnapshot) {
			wireMap(wireItems(q["components"])[0])["name"] = "example.org/other"
		}},
		{"argument", func(q, r, p wireObject, s *wireSnapshot) { p["argument_index"] = 1 }},
		{"recipe", func(q, r, p wireObject, s *wireSnapshot) { wireMap(p["witness"])["recipe_id"] = "unknown" }},
		{"witness-hash", func(q, r, p wireObject, s *wireSnapshot) {
			wireMap(p["witness"])["sha256"] = "0000000000000000000000000000000000000000000000000000000000000000"
		}},
		{"preimage", func(q, r, p wireObject, s *wireSnapshot) { wireMap(p["witness"])["source_byte_length"] = 1 }},
		{"path", func(q, r, p wireObject, s *wireSnapshot) { p["path_id"] = "unknown" }},
		{"http-path", func(q, r, p wireObject, s *wireSnapshot) {
			wireMap(wireMap(r["basis"])["http_path"])["path_id"] = "0000000000000000000000000000000000000000000000000000000000000000"
		}},
		{"scope", func(q, r, p wireObject, s *wireSnapshot) { p["scope"] = "other-run" }},
		{"target", func(q, r, p wireObject, s *wireSnapshot) { p["target_evidence"] = 90 }},
		{"same-point", func(q, r, p wireObject, s *wireSnapshot) { p["argument_evidence"] = 0 }},
		{"status", func(q, r, p wireObject, s *wireSnapshot) { r["status"] = "FALSE" }},
		{"basis-code", func(q, r, p wireObject, s *wireSnapshot) { wireMap(r["basis"])["code"] = "typed_call_present" }},
		{"snapshot", func(q, r, p wireObject, s *wireSnapshot) { r["snapshot_id"] = "old-snapshot" }},
		{"request", func(q, r, p wireObject, s *wireSnapshot) { r["request_id"] = "old-request" }},
		{"competing-proof", func(q, r, p wireObject, s *wireSnapshot) { wireMap(r["basis"])["class_property"] = wireObject{} }},
		{"missing-proof", func(q, r, p wireObject, s *wireSnapshot) { delete(wireMap(r["basis"]), "parser_class") }},
	}
	for _, tc := range mutate {
		t.Run(tc.name, func(t *testing.T) {
			q, r, s := parserExchange(t)
			p := wireMap(wireMap(r["basis"])["parser_class"])
			tc.f(q, r, p, s)
			e := contract.validateParserResult(q, r, s)
			if e == nil {
				e = correlateWireResponse(r, q)
			}
			if e == nil {
				t.Fatal("forged parser proof accepted")
			}
		})
	}
}

func TestSharedParserClassDomainAndByteEncoding(t *testing.T) {
	contract, err := readContract(filepath.Join("..", "schemas"))
	if err != nil {
		t.Fatal(err)
	}
	cases := []struct {
		name   string
		domain wireObject
		status string
		valid  bool
	}{
		{"too-short", wireObject{"kind": "http_body", "complete": true, "suffix_base64": "", "max_bytes": 1}, "FALSE", true},
		{"witness-does-not-fit", wireObject{"kind": "http_body", "complete": true, "suffix_base64": "", "max_bytes": 1020152}, "UNKNOWN", true},
		{"unsupported-suffix", wireObject{"kind": "http_body", "complete": true, "suffix_base64": "IQ=="}, "UNKNOWN", true},
		{"flat-ascii", wireObject{"kind": "singleton", "complete": true, "value_base64": base64.StdEncoding.EncodeToString([]byte("hello"))}, "FALSE", true},
		{"single-flow", wireObject{"kind": "singleton", "complete": true, "value_base64": base64.StdEncoding.EncodeToString([]byte("[]"))}, "UNKNOWN", true},
		{"non-ascii", wireObject{"kind": "singleton", "complete": true, "value_base64": base64.StdEncoding.EncodeToString([]byte("é"))}, "UNKNOWN", true},
		{"utf16", wireObject{"kind": "singleton", "complete": true, "value_base64": base64.StdEncoding.EncodeToString([]byte{255, 254, 104, 0, 105, 0})}, "UNKNOWN", true},
		{"padding-bits", wireObject{"kind": "singleton", "complete": true, "value_base64": "Zh=="}, "FALSE", false},
		{"base64-newline", wireObject{"kind": "singleton", "complete": true, "value_base64": "Zg==\n"}, "FALSE", false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			q, r, s := parserExchange(t)
			p := wireMap(wireMap(r["basis"])["parser_class"])
			p["domain"] = tc.domain
			delete(p, "witness")
			r["status"] = tc.status
			if tc.status == "UNKNOWN" {
				wireMap(r["basis"])["code"] = "parser_class_unknown"
			}
			if e := contract.validateParserResult(q, r, s); (e == nil) != tc.valid {
				t.Fatalf("valid=%v error=%v", tc.valid, e)
			}
		})
	}
}
