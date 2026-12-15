package main

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"sync"
	"testing"

	"example.org/postsca-go-analyzer/internal/protocol"
)

const httpJointProject = `package main
import ("net/http";"io")
type Pad struct{}
func Label(left,right string){}
func (*Pad) Stamp(left,right string){}
func main(){p:=&Pad{};mux:=http.NewServeMux();mux.HandleFunc("/",func(w http.ResponseWriter,r *http.Request){b,_:=io.ReadAll(r.Body);Label(string(b),"[]");p.Stamp(string(b),"[]")});http.ListenAndServe(":8080",mux)}
`

func openHTTPJointStream(t *testing.T, ref wireObject) *testStream {
	t.Helper()
	input, write := io.Pipe()
	read, output := io.Pipe()
	s := &testStream{enc: json.NewEncoder(write), dec: json.NewDecoder(read)}
	exit := make(chan int, 1)
	go func() {
		exit <- runWireSession(input, output, &s.log, filepath.Join("..", "schemas"))
		input.Close()
		output.Close()
	}()
	s.close = sync.OnceValue(func() int { write.Close(); read.Close(); return <-exit })
	t.Cleanup(func() { s.close() })
	hello := s.exchange(t, wireObject{"protocol_version": wireVersion, "query": "open", "project_ref": ref, "http_extension": "http-path/1", "shape_extension": "shape/1", "joint_extension": "http-joint/1"})
	s.id = wireText(hello["snapshot_id"])
	if hello["status"] != "OK" || hello["joint_extension"] != "http-joint/1" {
		t.Fatalf("open failed: %v", hello)
	}
	return s
}

func TestHTTPJointRealTypedSessionBothAPIsAndSnapshot(t *testing.T) {
	for _, symbol := range []string{"Label", "(*Pad).Stamp"} {
		t.Run(symbol, func(t *testing.T) {
			dir := operationProject(t, httpJointProject)
			ref := wireObject{"directory": dir, "package": ".", "tags": []string{}}
			q, r, _ := httpJointFixture(t)
			s := openHTTPJointStream(t, ref)
			refs := []string{}
			for i, item := range wireItems(wireMap(wireMap(r["basis"])["http_joint"])["cases"]) {
				req := frozenObject(wireMap(item)["request"])
				req["snapshot_id"], req["project_ref"] = s.id, ref
				wireMap(wireItems(req["components"])[0])["name"] = "example.org/operation-control"
				for _, b := range wireItems(req["bindings"]) {
					sel := wireMap(wireMap(b)["selector"])
					if sel["kind"] == "symbol" {
						sel["package"] = "example.org/operation-control"
						sel["names"] = []string{symbol}
					}
				}
				if i == 2 {
					writeFile(t, filepath.Join(dir, "main.go"), strings.ReplaceAll(httpJointProject, "string(b)", `"independent"`))
				}
				response := s.exchange(t, req)
				if response["status"] != "TRUE" {
					t.Fatalf("%s: %v", symbol, response)
				}
				c := wireMap(wireMap(response["basis"])["http_case"])
				if c == nil {
					t.Fatalf("missing case: %v", response)
				}
				seed := wireMap(c["seed"])
				call := wireMap(seed["call"])
				if call["sha256"] != digestJoint([]byte(httpJointProject)) {
					t.Fatal("HTTP seed used mutated file bytes")
				}
				if symbol != "Label" && seed["receiver_id"] == nil {
					t.Fatal("method receiver identity omitted")
				}
				refs = append(refs, wireText(c["case_ref"]))
			}
			q["snapshot_id"], q["project_ref"], q["cases"] = s.id, ref, refs
			q["constraints"] = []any{wireObject{"kind": "same_path", "cases": refs}}
			response := s.exchange(t, q)
			if response["status"] != "TRUE" || wireMap(response["basis"])["code"] != "http_joint_witness_valid" {
				t.Fatalf("joint: %v", response)
			}
			foreign := append([]string{}, refs...)
			foreign[1] = "foreign-snapshot/condition/http/0"
			q["request_id"] = "foreign"
			q["cases"] = foreign
			q["constraints"] = []any{wireObject{"kind": "same_path", "cases": foreign}}
			response = s.exchange(t, q)
			if response["status"] != "ERROR" || s.close() != 2 {
				t.Fatal("foreign case accepted")
			}
			if bytes.Count(s.log.Bytes(), []byte(`"event":"project_load"`)) != 1 {
				t.Fatalf("project reloaded: %s", s.log.Bytes())
			}
		})
	}
}

func TestHTTPJointRealSharedWrapperDifferentContexts(t *testing.T) {
	for _, pair := range [][]string{{"First", "Second"}, {"(*Pad).First", "(*Pad).Second"}} {
		t.Run(pair[0], func(t *testing.T) {
			original, err := os.ReadFile(filepath.Join("..", "..", "tests", "fixtures", "http-joint-contexts", "main.go"))
			if err != nil {
				t.Fatal(err)
			}
			dir := operationProject(t, string(original))
			record := ""
			if base := os.Getenv("POSTSCA_HTTP_JOINT_RECORD"); base != "" {
				name := "functions"
				if strings.HasPrefix(pair[0], "(") {
					name = "methods"
				}
				record = filepath.Join(base, name)
				if err = os.MkdirAll(record, 0755); err != nil {
					t.Fatal(err)
				}
				writeFile(t, filepath.Join(record, "main.go"), string(original))
				writeFile(t, filepath.Join(record, "go.mod"), "module example.org/operation-control\n\ngo 1.26.0\n")
			}
			recordJSON := func(name string, value any) {
				if record != "" {
					raw, e := json.MarshalIndent(value, "", "  ")
					if e != nil {
						t.Fatal(e)
					}
					if e = os.WriteFile(filepath.Join(record, name), append(raw, '\n'), 0644); e != nil {
						t.Fatal(e)
					}
				}
			}
			ref := wireObject{"directory": dir, "package": ".", "tags": []string{}}
			q, r, _ := httpJointFixture(t)
			s := openHTTPJointStream(t, ref)
			refs := []string{}
			seeds := []protocol.HTTPExecutionSeed{}
			for i, symbol := range pair {
				// Genuine control and class cases are produced by the real Go
				// session. No seed/status/domain is injected or edited here.
				row := wireMap(wireItems(wireMap(wireMap(r["basis"])["http_joint"])["cases"])[i+1])
				req := frozenObject(row["request"])
				req["snapshot_id"], req["project_ref"] = s.id, ref
				wireMap(wireItems(req["components"])[0])["name"] = "example.org/operation-control"
				for _, item := range wireItems(req["bindings"]) {
					sel := wireMap(wireMap(item)["selector"])
					if sel["kind"] == "symbol" {
						sel["package"] = "example.org/operation-control"
						sel["names"] = []string{symbol}
					}
				}
				response := s.exchange(t, req)
				recordJSON(fmt.Sprintf("condition-%d.request.json", i), req)
				recordJSON(fmt.Sprintf("condition-%d.response.json", i), response)
				if response["status"] != "TRUE" {
					t.Fatalf("%s observation: %v", symbol, response)
				}
				c := wireMap(wireMap(response["basis"])["http_case"])
				refs = append(refs, wireText(c["case_ref"]))
				var seed protocol.HTTPExecutionSeed
				raw, _ := json.Marshal(c["seed"])
				if err = json.Unmarshal(raw, &seed); err != nil {
					t.Fatal(err)
				}
				seeds = append(seeds, seed)
			}
			if !sameCall(seeds[0].Call, seeds[1].Call) {
				t.Fatal("control does not exercise the same physical wrapper expression")
			}
			if seeds[0].Call.SHA256 != digestJoint(original) || seeds[1].Call.SHA256 != digestJoint(original) {
				t.Fatal("wrapper evidence is not tied to original parsed bytes")
			}
			if jsonSame(seeds[0].Frames, seeds[1].Frames) || jsonSame(seeds[0].Chain, seeds[1].Chain) {
				t.Fatal("distinct supplied callbacks lost their invocation contexts")
			}
			if seeds[0].Arguments[0].SourceID != seeds[1].Arguments[0].SourceID {
				t.Fatal("this control requires the same HTTP body")
			}
			if strings.HasPrefix(pair[0], "(") && (seeds[0].ReceiverID == nil || seeds[1].ReceiverID == nil || *seeds[0].ReceiverID == *seeds[1].ReceiverID) {
				t.Fatal("distinct actual receiver objects were not retained")
			}
			q["snapshot_id"], q["project_ref"], q["cases"] = s.id, ref, refs
			q["constraints"] = []any{wireObject{"kind": "same_path", "cases": refs}}
			response := s.exchange(t, q)
			recordJSON("joint.request.json", q)
			recordJSON("joint.response.json", response)
			if response["status"] != "FALSE" || wireMap(response["basis"])["code"] != "http_joint_incompatible_context" {
				t.Fatalf("distinct targets at one wrapper coordinate were joined: %v", response)
			}
			if s.close() != 0 {
				t.Fatal("joint contradiction should be a normal result")
			}
			if record != "" {
				if err = os.WriteFile(filepath.Join(record, "session.jsonl"), s.log.Bytes(), 0644); err != nil {
					t.Fatal(err)
				}
			}
		})
	}
}

func TestHTTPJointRealReceiverAliasUsesCanonicalDeclaration(t *testing.T) {
	source := strings.Replace(httpJointProject, "type Pad struct{}", "type Pad struct{}\ntype Alias = Pad", 1)
	dir := operationProject(t, source)
	ref := wireObject{"directory": dir, "package": ".", "tags": []string{}}
	q, r, _ := httpJointFixture(t)
	s := openHTTPJointStream(t, ref)
	refs := []string{}
	var first *protocol.HTTPExecutionSeed
	for i, item := range wireItems(wireMap(wireMap(r["basis"])["http_joint"])["cases"]) {
		symbol := "(*Alias).Stamp"
		if i == 1 {
			symbol = "(*Pad).Stamp"
		}
		req := frozenObject(wireMap(item)["request"])
		req["snapshot_id"], req["project_ref"] = s.id, ref
		wireMap(wireItems(req["components"])[0])["name"] = "example.org/operation-control"
		for _, item := range wireItems(req["bindings"]) {
			sel := wireMap(wireMap(item)["selector"])
			if sel["kind"] == "symbol" {
				sel["package"] = "example.org/operation-control"
				sel["names"] = []string{symbol}
			}
		}
		response := s.exchange(t, req)
		if response["status"] != "TRUE" {
			t.Fatalf("alias condition: %v", response)
		}
		c := wireMap(wireMap(response["basis"])["http_case"])
		var seed protocol.HTTPExecutionSeed
		raw, _ := json.Marshal(c["seed"])
		if err := json.Unmarshal(raw, &seed); err != nil {
			t.Fatal(err)
		}
		if seed.Operation.Symbol != symbol || seed.Declaration.Symbol != "(*Pad).Stamp" {
			t.Fatalf("requested and actual declaration confused: %+v", seed)
		}
		if first == nil {
			first = &seed
		} else if !sameCall(first.Call, seed.Call) || first.Declaration != seed.Declaration || !reflect.DeepEqual(first.ReceiverID, seed.ReceiverID) {
			t.Fatal("alias did not identify the same actual invocation")
		}
		refs = append(refs, wireText(c["case_ref"]))
	}
	q["snapshot_id"], q["project_ref"], q["cases"] = s.id, ref, refs
	q["constraints"] = []any{wireObject{"kind": "same_path", "cases": refs}}
	response := s.exchange(t, q)
	if response["status"] != "TRUE" || wireMap(response["basis"])["code"] != "http_joint_witness_valid" {
		t.Fatalf("alias became a false call contradiction: %v", response)
	}
}

func TestHTTPJointUnsupportedStringClassOnBytesKeepsIndependentCases(t *testing.T) {
	source := `package main
import("net/http";"io")
type Pad struct{}
func Bytes(left,right []byte){}
func (*Pad) Bytes(left,right []byte){}
func main(){p:=&Pad{};http.HandleFunc("/",func(w http.ResponseWriter,r *http.Request){b,_:=io.ReadAll(r.Body);Bytes(b,[]byte("[]"));p.Bytes(b,[]byte("[]"))});http.ListenAndServe(":8080",nil)}
`
	for _, symbol := range []string{"Bytes", "(*Pad).Bytes"} {
		t.Run(symbol, func(t *testing.T) {
			dir := operationProject(t, source)
			ref := wireObject{"directory": dir, "package": ".", "tags": []string{}}
			_, r, _ := httpJointFixture(t)
			s := openHTTPJointStream(t, ref)
			for i, item := range wireItems(wireMap(wireMap(r["basis"])["http_joint"])["cases"]) {
				req := frozenObject(wireMap(item)["request"])
				req["snapshot_id"], req["project_ref"] = s.id, ref
				wireMap(wireItems(req["components"])[0])["name"] = "example.org/operation-control"
				for _, item := range wireItems(req["bindings"]) {
					sel := wireMap(wireMap(item)["selector"])
					if sel["kind"] == "symbol" {
						sel["package"] = "example.org/operation-control"
						sel["names"] = []string{symbol}
					}
				}
				response := s.exchange(t, req)
				basis := wireMap(response["basis"])
				if i < 2 {
					if response["status"] != "TRUE" || basis["http_case"] == nil {
						t.Fatalf("independent HTTP result lost: %v", response)
					}
				} else {
					if response["status"] != "UNKNOWN" || basis["code"] != "class_property_unknown" || basis["http_case"] != nil {
						t.Fatalf("unsupported predicate promoted or errored: %v", response)
					}
					if wireMap(basis["http_path"])["byte_relation"] != "unknown" {
						t.Fatal("predicate's withheld relation changed")
					}
				}
			}
			if s.close() != 0 {
				t.Fatal("unsupported class must not abort the session")
			}
		})
	}
}

func httpJointFixture(t *testing.T) (wireObject, wireObject, *wireSnapshot) {
	t.Helper()
	data, err := os.ReadFile(filepath.Join("..", "..", "tests", "fixtures", "http-joint-contract", "exchange.json"))
	if err != nil {
		t.Fatal(err)
	}
	var pair wireObject
	if err = json.Unmarshal(data, &pair); err != nil {
		t.Fatal(err)
	}
	q, r := wireMap(pair["request"]), wireMap(pair["response"])
	s := &wireSnapshot{id: wireText(q["snapshot_id"]), httpJoint: true, httpCases: map[string]httpObservedCase{}}
	for _, item := range wireItems(wireMap(wireMap(r["basis"])["http_joint"])["cases"]) {
		row := wireMap(item)
		rq, rs := wireMap(row["request"]), wireMap(row["response"])
		var proof protocol.HTTPCaseProof
		raw, _ := json.Marshal(wireMap(rs["basis"])["http_case"])
		if err = json.Unmarshal(raw, &proof); err != nil {
			t.Fatal(err)
		}
		projected, ok := projectWireCondition(rq)
		if !ok {
			t.Fatal("fixture does not project")
		}
		s.httpCases[proof.CaseRef] = httpObservedCase{&proof, frozenObject(rq), frozenObject(rs), projected}
	}
	return q, r, s
}

func TestSharedHTTPJointContractAndTampering(t *testing.T) {
	c, e := readContract(filepath.Join("..", "schemas"))
	if e != nil {
		t.Fatal(e)
	}
	q, r, s := httpJointFixture(t)
	if e = c.validateHTTPJointResult(q, r, s); e != nil {
		t.Fatal(e)
	}
	mutations := []struct {
		name string
		f    func(wireObject, wireObject, *wireSnapshot)
	}{
		{"missing-case", func(q, r wireObject, s *wireSnapshot) { delete(s.httpCases, wireText(wireItems(q["cases"])[0])) }},
		{"foreign-case", func(q, r wireObject, s *wireSnapshot) { wireItems(q["cases"])[0] = "another-snapshot/case" }},
		{"changed-condition-response", func(q, r wireObject, s *wireSnapshot) {
			p := wireMap(wireMap(r["basis"])["http_joint"])
			wireMap(wireMap(wireItems(p["cases"])[0])["response"])["status"] = "FALSE"
		}},
		{"changed-snapshot", func(q, r wireObject, s *wireSnapshot) {
			p := wireMap(wireMap(r["basis"])["http_joint"])
			wireMap(wireMap(wireItems(p["cases"])[0])["request"])["snapshot_id"] = "foreign"
		}},
		{"changed-seed", func(q, r wireObject, s *wireSnapshot) {
			p := wireMap(wireMap(r["basis"])["http_joint"])
			wireMap(p["seed"])["path_id"] = "0000000000000000000000000000000000000000000000000000000000000000"
		}},
		{"changed-witness", func(q, r wireObject, s *wireSnapshot) {
			p := wireMap(wireMap(r["basis"])["http_joint"])
			wireMap(p["common_witness"])["source_byte_length"] = 3
		}},
		{"wrong-status", func(q, r wireObject, s *wireSnapshot) { r["status"] = "FALSE" }},
		{"wrong-bindings", func(q, r wireObject, s *wireSnapshot) { wireMap(q["bindings"])["target"] = "another-call" }},
	}
	for _, tc := range mutations {
		t.Run(tc.name, func(t *testing.T) {
			q, r, s := httpJointFixture(t)
			tc.f(q, r, s)
			if e := c.validateHTTPJointResult(q, r, s); e == nil {
				t.Fatal("altered joint accepted")
			}
		})
	}
}

// These are algorithm controls on explicit reviewed seeds, not claims that the
// bounded Go collector enumerates all these alternatives in an application.
func TestHTTPJointSyntheticSeedCompatibility(t *testing.T) {
	for _, tc := range []struct {
		name, status, code string
		mutate             func([]httpObservedCase)
	}{
		{"compatible", "TRUE", "witness_valid", func(c []httpObservedCase) {}},
		{"individual-false", "UNKNOWN", "indeterminate_case", func(c []httpObservedCase) { c[1].response["status"] = "FALSE" }},
		{"individual-unknown", "UNKNOWN", "indeterminate_case", func(c []httpObservedCase) { c[1].response["status"] = "UNKNOWN" }},
		{"different-argument", "FALSE", "incompatible_argument", func(c []httpObservedCase) { v := 1; c[2].proof.ArgumentIndex = &v }},
		{"different-call", "FALSE", "incompatible_context", func(c []httpObservedCase) { c[2].proof.Seed.Call.Line++ }},
		{"different-object", "FALSE", "incompatible_context", func(c []httpObservedCase) {
			a, b := "object/1", "object/2"
			c[0].proof.Seed.ReceiverID = &a
			c[2].proof.Seed.ReceiverID = &b
		}},
		{"unknown-object", "UNKNOWN", "context_not_established", func(c []httpObservedCase) { a := "unknown"; c[2].proof.Seed.ReceiverID = &a }},
		{"same-point-other-context", "UNKNOWN", "context_not_established", func(c []httpObservedCase) {
			c[2].proof.Seed.Frames[0].Values[0].Value = `{"kind":"text","bytes":"eA=="}`
		}},
		{"other-source", "UNKNOWN", "context_not_established", func(c []httpObservedCase) {
			c[2].proof.Seed.Arguments[0].SourceID = "request/2/body"
			c[2].proof.Seed.Domains[0].SourceID = "request/2/body"
			c[2].proof.Seed.Route.SourceID = "request/2/body"
		}},
		{"disjoint-source-bounds-overlapping-output", "UNKNOWN", "context_not_established", func(c []httpObservedCase) {
			for i := range c {
				lo, hi := 2, 2
				c[i].proof.Seed.Domains[0].MinBytes = lo
				c[i].proof.Seed.Domains[0].MaxBytes = &hi
			}
			lo, hi := 1, 1
			c[1].proof.Seed.Domains[0].MinBytes = lo
			c[1].proof.Seed.Domains[0].MaxBytes = &hi
			c[1].proof.Seed.Arguments[0].SuffixBase64 = "XQ=="
		}},
		{"disjoint-bounds", "FALSE", "incompatible_domain", func(c []httpObservedCase) {
			v := 2
			c[1].proof.Seed.Domains[0].MaxBytes = &v
			c[2].proof.Seed.Domains[0].MinBytes = 3
		}},
		{"different-singletons", "FALSE", "incompatible_domain", func(c []httpObservedCase) {
			for i := range c {
				c[i].proof.Seed.Arguments[0].SourceID = ""
				c[i].proof.Seed.Arguments[0].ValueBase64 = base64.StdEncoding.EncodeToString([]byte("[]"))
			}
			c[2].proof.Seed.Arguments[0].ValueBase64 = base64.StdEncoding.EncodeToString([]byte(`["x"]`))
		}},
		{"independent-witnesses-no-common-value", "UNKNOWN", "no_common_witness", func(c []httpObservedCase) { c[1].proof.Kind = "parser_class" }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			q, _, s := httpJointFixture(t)
			cases := []httpObservedCase{}
			for _, ref := range wireItems(q["cases"]) {
				cases = append(cases, s.httpCases[wireText(ref)])
			}
			tc.mutate(cases)
			status, code, reason, _, _, w := evaluateHTTPJoint(cases)
			if status != tc.status || code != tc.code || reason == "" {
				t.Fatalf("got %s/%s (%s), want %s/%s", status, code, reason, tc.status, tc.code)
			}
			if (status == "TRUE") != (w != nil) {
				t.Fatal("witness/status mismatch")
			}
		})
	}
}
