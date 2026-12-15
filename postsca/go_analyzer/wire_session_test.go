package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"io"
	"path/filepath"
	"strings"
	"sync"
	"testing"
)

type testStream struct {
	enc   *json.Encoder
	dec   *json.Decoder
	log   bytes.Buffer
	close func() int
	id    string
}

func TestExecutableScopeRequestKeepsLegacyShapeAndExactOperations(t *testing.T) {
	req := map[string]any{"query": "executable_scope", "protocol_version": wireVersion, "snapshot_id": "snap", "request_id": "executable-scope"}
	if ops, err := executableOperations(req); err != nil || len(ops) != 0 {
		t.Fatal(ops, err)
	}
	req["operations"] = []any{[]any{"example.org/fixture", "example.org/fixture/pkg", "Visit"}}
	ops, err := executableOperations(req)
	if err != nil || len(ops) != 1 || ops[0].Package != "example.org/fixture/pkg" || ops[0].Symbol != "Visit" {
		t.Fatal(ops, err)
	}
	for _, invalid := range []any{nil, "Visit", []any{[]any{"example.org/fixture", "Visit"}}, []any{[]any{"", "pkg", "Visit"}}} {
		req["operations"] = invalid
		if _, err := executableOperations(req); err == nil {
			t.Errorf("accepted invalid request: %v", invalid)
		}
	}
}

func TestWireNegotiatesReceiverInventoryVersions(t *testing.T) {
	req, schemas := readWireFixture(t, "operation")
	for _, version := range []string{"1", "2"} {
		t.Run(version, func(t *testing.T) {
			inventory := "receiver-inventory/" + version
			coverage := "call-coverage/" + version
			open := map[string]any{"protocol_version": wireVersion, "query": "open", "project_ref": req["project_ref"],
				"inventory_extension": inventory, "coverage_extension": coverage}
			var input, output, journal bytes.Buffer
			if err := json.NewEncoder(&input).Encode(open); err != nil {
				t.Fatal(err)
			}
			if code := runWireSession(&input, &output, &journal, schemas); code != 0 {
				t.Fatalf("open failed (%d): %s", code, output.String())
			}
			var hello map[string]any
			if err := json.NewDecoder(&output).Decode(&hello); err != nil {
				t.Fatal(err)
			}
			if hello["inventory_extension"] != inventory || hello["coverage_extension"] != coverage {
				t.Fatalf("unexpected negotiated extension: %v", hello)
			}
			names := map[string]bool{}
			for _, c := range wireItems(hello["capabilities"]) {
				cap := wireMap(c)
				if cap["handler_id"] == "configuration.receiver_inventory" {
					symbol := wireMap(wireMap(cap["binding"])["symbol"])
					for _, name := range wireItems(symbol["names"]) {
						names[wireText(name)] = true
					}
				}
			}
			if !names["(*Policy).Sanitize"] || (version == "1" && len(names) != 1) || (version == "2" && len(names) != 4) {
				t.Fatalf("wrong reader contract for version %s: %v", version, names)
			}
		})
	}
}

func openTestStream(t *testing.T, schemaRoot string, ref map[string]any) *testStream {
	t.Helper()
	input, write := io.Pipe()
	read, output := io.Pipe()
	s := &testStream{enc: json.NewEncoder(write), dec: json.NewDecoder(read)}
	exit := make(chan int, 1)
	go func() {
		exit <- runWireSession(input, output, &s.log, schemaRoot)
		input.Close()
		output.Close()
	}()
	s.close = sync.OnceValue(func() int {
		write.Close()
		read.Close()
		return <-exit
	})
	t.Cleanup(func() { s.close() })
	open := s.exchange(t, map[string]any{"protocol_version": wireVersion, "query": "open", "project_ref": ref})
	s.id = wireText(open["snapshot_id"])
	if s.id == "" || open["status"] != "OK" || open["project_loads"] != float64(1) ||
		len(wireItems(wireMap(open["inventory"])["modules"])) == 0 {
		t.Fatalf("unexpected open response: %v", open)
	}
	if caps := wireItems(open["joint_capabilities"]); len(caps) != 1 || caps[0] != "local_receiver_pair" {
		t.Fatalf("unexpected snapshot joint capabilities: %v", caps)
	}
	forms := map[string]int{}
	for _, item := range wireItems(open["capabilities"]) {
		capability := wireMap(item)
		if capability["kind"] == "operation" && capability["state"] == "present" {
			symbol := wireMap(wireMap(capability["binding"])["symbol"])
			forms[wireText(symbol["form"])]++
		}
	}
	if len(forms) != 3 || forms["go_function"] != 1 || forms["go_value_method"] != 1 || forms["go_pointer_method"] != 1 {
		t.Fatalf("unexpected registered operation forms: %v", forms)
	}
	return s
}

func (s *testStream) exchange(t *testing.T, value map[string]any) map[string]any {
	t.Helper()
	if err := s.enc.Encode(value); err != nil {
		t.Fatal(err)
	}
	var response map[string]any
	if err := s.dec.Decode(&response); err != nil {
		t.Fatal(err)
	}
	return response
}

func TestWireSessionRetainsParsedBuildAcrossRequests(t *testing.T) {
	original := "package main\nfunc First() {}\nfunc Second() {}\nfunc main() {\n First()\n}\n"
	modified := strings.Replace(original, " First()\n}", " First()\n Second()\n}", 1)
	dir := operationProject(t, original)
	source := filepath.Join(dir, "main.go")
	req, schemas := readWireFixture(t, "operation")
	ref := wireMap(req["project_ref"])
	ref["directory"] = dir
	comp := wireMap(wireItems(req["components"])[0])
	comp["name"] = "example.org/operation-control"
	sel := wireMap(wireMap(wireItems(req["bindings"])[0])["selector"])
	sel["package"] = comp["name"]

	check := func(s *testStream, symbol, id, status, code, content string, line int) {
		t.Helper()
		sel["names"] = []string{symbol}
		req["snapshot_id"], req["request_id"] = s.id, id
		response := s.exchange(t, req)
		basis := wireMap(response["basis"])
		evidence := wireItems(basis["evidence"])
		if err := correlateWireResponse(response, req); err != nil || response["status"] != status ||
			basis["code"] != code || len(evidence) != 1 {
			t.Fatalf("unexpected %s response: %v (%v)", symbol, response, err)
		}
		loc := wireMap(evidence[0])
		if loc["file"] != source || loc["sha256"] != fmt.Sprintf("%x", sha256.Sum256([]byte(content))) || loc["line"] != float64(line) {
			t.Fatalf("incorrect physical source for %s: %v", symbol, loc)
		}
	}
	first := openTestStream(t, schemas, ref)
	check(first, "First", "first-call", "TRUE", "typed_call_present", original, 5)
	writeFile(t, source, modified)
	check(first, "Second", "second-call", "FALSE", "typed_call_absent", original, 1)
	if first.close() != 0 {
		t.Fatal("expected clean EOF")
	}
	lines := strings.Split(strings.TrimSpace(first.log.String()), "\n")
	if len(lines) != 3 {
		t.Fatalf("unexpected journal: %s", &first.log)
	}
	for i, line := range lines {
		var event map[string]any
		if err := json.Unmarshal([]byte(line), &event); err != nil {
			t.Fatal(err)
		}
		want := []string{"project_load", "check", "check"}[i]
		if event["event"] != want || event["snapshot_id"] != first.id || event["project_loads"] != float64(1) {
			t.Fatalf("unexpected load or change of snapshot: %v", event)
		}
	}
	fresh := openTestStream(t, schemas, ref)
	if fresh.id == first.id {
		t.Fatal("a new open must receive a distinct snapshot ID")
	}
	check(fresh, "Second", "fresh-second-call", "TRUE", "typed_call_present", modified, 6)
}

func TestWireSessionRejectsForeignSnapshotAndBuildBeforeDispatch(t *testing.T) {
	for _, field := range []string{"snapshot_id", "directory", "package", "tags"} {
		t.Run(field, func(t *testing.T) {
			req, schemas := readWireFixture(t, "joint_feasibility")
			ref := wireMap(req["project_ref"])
			s := openTestStream(t, schemas, ref)
			req["snapshot_id"] = s.id
			switch field {
			case "snapshot_id":
				req["snapshot_id"] = "other"
			case "directory":
				ref["directory"] = t.TempDir()
			case "package":
				ref["package"] = "./other"
			case "tags":
				ref["tags"] = []string{"other"}
			}
			resp := s.exchange(t, req)
			basis := wireMap(resp["basis"])
			if resp["status"] != "ERROR" || basis["code"] != "invalid_request" || !strings.Contains(wireText(basis["reason"]), "open snapshot") || s.close() != 2 {
				t.Fatalf("unexpected mismatch response: %v", resp)
			}
		})
	}
}

func TestWireSessionOpenErrorsAreTerminal(t *testing.T) {
	req, schemas := readWireFixture(t, "operation")
	ref := wireMap(req["project_ref"])
	ref["directory"] = filepath.Join(t.TempDir(), "missing")
	payload, err := json.Marshal(map[string]any{"protocol_version": wireVersion, "query": "open", "project_ref": ref})
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct{ input, code string }{{string(payload), "package_load_error"}, {"{", "invalid_request"}} {
		var output, log bytes.Buffer
		if runWireSession(strings.NewReader(tc.input), &output, &log, schemas) != 2 {
			t.Fatalf("expected open error: %s", &output)
		}
		var resp map[string]any
		if err := json.Unmarshal(output.Bytes(), &resp); err != nil || resp["status"] != "ERROR" || wireMap(resp["basis"])["code"] != tc.code {
			t.Fatalf("unexpected response: %s (%v)", &output, err)
		}
	}
}
