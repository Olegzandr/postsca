package main

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"

	"example.org/postsca-go-analyzer/internal/program"
)

func shapeExchange(t *testing.T) (wireObject, wireObject) {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join("..", "..", "tests", "fixtures", "shape-contract", "exchange.json"))
	if err != nil {
		t.Fatal(err)
	}
	var pair wireObject
	if err = json.Unmarshal(raw, &pair); err != nil {
		t.Fatal(err)
	}
	return wireMap(pair["request"]), wireMap(pair["response"])
}

func TestSharedClassProofCorrelation(t *testing.T) {
	contract, err := readContract(filepath.Join("..", "schemas"))
	if err != nil {
		t.Fatal(err)
	}
	snapshot := &wireSnapshot{program: &program.Session{ClassShapes: true, HTTPPaths: true}}
	request, response := shapeExchange(t)
	if err = contract.validateClassResult(request, response, snapshot); err != nil {
		t.Fatal(err)
	}
	if err = contract.validateClassResult(request, response, nil); err == nil {
		t.Fatal("unnegotiated proof accepted")
	}
	changes := []struct {
		name   string
		change func(wireObject)
	}{
		{"class", func(r wireObject) {
			wireMap(wireMap(r["basis"])["class_property"])["class_id"] = "yaml.scanner_pathological_nesting"
		}},
		{"argument", func(r wireObject) { wireMap(wireMap(r["basis"])["class_property"])["argument_index"] = 1 }},
		{"interpretation", func(r wireObject) { wireMap(wireMap(r["basis"])["class_property"])["interpretation"] = "actual" }},
		{"status", func(r wireObject) { r["status"] = "FALSE" }},
		{"witness", func(r wireObject) { wireMap(wireMap(r["basis"])["class_property"])["witness_value"] = "{}" }},
		{"evidence", func(r wireObject) { wireMap(wireMap(r["basis"])["class_property"])["argument_evidence"] = 99 }},
		{"missing-proof", func(r wireObject) { delete(wireMap(r["basis"]), "class_property") }},
		{"bad-path", func(r wireObject) { wireMap(wireMap(r["basis"])["class_property"])["path_id"] = "not-a-sha256" }},
		{"bad-scope", func(r wireObject) { wireMap(wireMap(r["basis"])["class_property"])["scope"] = "another-scope" }},
		{"same-point", func(r wireObject) { wireMap(wireMap(r["basis"])["class_property"])["argument_evidence"] = 0 }},
		{"duplicate-chain", func(r wireObject) { wireMap(wireMap(r["basis"])["class_property"])["chain_evidence"] = []any{0, 0} }},
		{"blank-reason", func(r wireObject) { wireMap(wireMap(r["basis"])["class_property"])["reason"] = "  " }},
		{"blank-constraint", func(r wireObject) { wireMap(wireMap(r["basis"])["class_property"])["constraints"] = []any{" "} }},
	}
	for _, tc := range changes {
		t.Run(tc.name, func(t *testing.T) {
			req, res := shapeExchange(t)
			tc.change(res)
			if e := contract.validateClassResult(req, res, snapshot); e == nil {
				t.Fatal("invalid class proof accepted")
			}
		})
	}
}

func TestClassProofDomainAndWitness(t *testing.T) {
	contract, err := readContract(filepath.Join("..", "schemas"))
	if err != nil {
		t.Fatal(err)
	}
	snapshot := &wireSnapshot{program: &program.Session{ClassShapes: true, HTTPPaths: true}}
	for _, tc := range []struct {
		name            string
		domain          wireObject
		status          string
		witness, source *string
		valid           bool
	}{
		{"arbitrary", wireObject{"kind": "all_strings", "complete": true}, "TRUE", shapeText("[]"), shapeText("[]"), true},
		{"short-domain", wireObject{"kind": "http_body", "complete": true, "max_bytes": 1}, "FALSE", nil, nil, true},
		{"suffix-disjoint", wireObject{"kind": "http_body", "complete": true, "suffix": "!"}, "FALSE", nil, nil, true},
		{"utf8-bytes", wireObject{"kind": "http_body", "complete": true, "max_bytes": 5}, "TRUE", shapeText("[\"ё\"]"), shapeText("[\"ё\"]"), false},
		{"wrong-preimage", wireObject{"kind": "http_body", "complete": true, "suffix": " "}, "TRUE", shapeText("[]"), shapeText("[]"), false},
		{"failed-search-is-not-false", wireObject{"kind": "all_strings", "complete": true}, "FALSE", nil, nil, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			req, res := shapeExchange(t)
			res["status"] = tc.status
			basis := wireMap(res["basis"])
			proof := wireMap(basis["class_property"])
			proof["scope"] = "admitted_request"
			proof["domain"] = tc.domain
			delete(proof, "witness_value")
			if tc.witness != nil {
				proof["witness_value"] = *tc.witness
			}
			if tc.source != nil {
				proof["witness_source"] = *tc.source
			}
			http := wireObject{"model": "http-admitted-body/1", "byte_relation": "identity"}
			for _, key := range []string{"path_id", "scope", "target_evidence", "argument_evidence", "argument_index", "chain_evidence"} {
				http[key] = proof[key]
			}
			basis["http_path"] = http
			if e := contract.validateClassResult(req, res, snapshot); (e == nil) != tc.valid {
				t.Fatalf("valid=%v, err=%v", tc.valid, e)
			}
		})
	}
}

func shapeText(value string) *string { return &value }
