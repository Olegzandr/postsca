package main

import (
	"strings"
	"testing"
)

const jointMethodProject = `package main
type T struct { Enabled bool }
func (*T) First() {}
func (*T) Second() {}
func main() {
	p := &T{}
	q := p
	p.First()
	q.Second()
	p.First()
}
`

func jointTestSession(t *testing.T) (*testStream, map[string]any) {
	t.Helper()
	req, schemas := readWireFixture(t, "operation")
	ref := wireMap(req["project_ref"])
	ref["directory"] = operationProject(t, jointMethodProject)
	return openTestStream(t, schemas, ref), ref
}

func methodObservation(t *testing.T, s *testStream, ref map[string]any, id, method, operand string) (map[string]any, string) {
	t.Helper()
	req, _ := readWireFixture(t, "operation")
	req["snapshot_id"], req["request_id"], req["project_ref"] = s.id, id, ref
	module := "example.org/operation-control"
	wireMap(wireItems(req["components"])[0])["name"] = module
	op := wireMap(wireItems(req["bindings"])[0])
	op["id"] = operand
	sel := wireMap(op["selector"])
	sel["package"], sel["names"] = module, []string{"(*T)." + method}
	req["bindings"] = []any{op, map[string]any{"id": operand + "_recv", "kind": "object",
		"description": "Receiver of the selected operation.", "selector": map[string]any{"kind": "receiver", "of": operand}}}
	wireMap(wireMap(req["condition"])["parameters"])["subject"] = operand
	reply := s.exchange(t, req)
	if reply["status"] != "TRUE" || wireMap(reply["basis"])["code"] != "typed_call_present" {
		t.Fatalf("method observation %s: %v", id, reply)
	}
	return req, s.id + "/" + id + "/call/"
}

func jointPair(t *testing.T, s *testStream, ref map[string]any, a, b string, receivers bool) map[string]any {
	t.Helper()
	req, _ := readWireFixture(t, "joint_feasibility")
	req["snapshot_id"], req["project_ref"] = s.id, ref
	delete(req, "external_refs")
	req["cases"] = []string{a, b}
	rules := []any{map[string]any{"kind": "same_path", "cases": []string{a, b}}}
	if receivers {
		req["bindings"] = map[string]any{"first_recv": "shared_receiver", "second_recv": "shared_receiver"}
		rules = append(rules, map[string]any{"kind": "same_instance", "bindings": []string{"first_recv", "second_recv"}})
	} else {
		req["bindings"] = map[string]any{"first": "first"}
	}
	req["constraints"] = rules
	return req
}

func TestWireJointSeparatesSharedCallAndReceiver(t *testing.T) {
	s, ref := jointTestSession(t)
	_, first := methodObservation(t, s, ref, "first-query", "First", "first")
	_, another := methodObservation(t, s, ref, "repeat-first", "First", "first")
	_, second := methodObservation(t, s, ref, "second-query", "Second", "second")
	for _, tc := range []struct {
		id, a, b, status string
		receivers        bool
	}{
		{"receiver", first + "0", second + "0", "TRUE", true},
		{"one-call", first + "0", another + "0", "TRUE", false},
		{"different-calls", first + "0", another + "1", "FALSE", false},
	} {
		req := jointPair(t, s, ref, tc.a, tc.b, tc.receivers)
		req["request_id"] = tc.id
		reply := s.exchange(t, req)
		if err := correlateWireResponse(reply, req); err != nil || reply["status"] != tc.status {
			t.Fatalf("%s: %v (%v)", tc.id, reply, err)
		}
		if tc.id == "different-calls" && wireMap(reply["basis"])["code"] != "different_calls" {
			t.Fatalf("expected distinct physical call sites: %v", reply)
		}
	}
	req := jointPair(t, s, ref, first+"0", second+"0", true)
	req["request_id"] = "ordered"
	req["constraints"] = append(wireItems(req["constraints"]), map[string]any{"kind": "precedes", "before": first + "0", "after": second + "0"})
	reply := s.exchange(t, req)
	if reply["status"] != "UNKNOWN" || wireMap(reply["basis"])["code"] != "unsupported" {
		t.Fatalf("unsupported ordering constraint: %v", reply)
	}
}

func TestWireJointRejectsForeignCase(t *testing.T) {
	first, ref := jointTestSession(t)
	_, old := methodObservation(t, first, ref, "first-query", "First", "first")
	first.close()
	_, schemas := readWireFixture(t, "operation")
	fresh := openTestStream(t, schemas, ref)
	_, current := methodObservation(t, fresh, ref, "second-query", "Second", "second")
	reply := fresh.exchange(t, jointPair(t, fresh, ref, old+"0", current+"0", true))
	basis := wireMap(reply["basis"])
	if reply["status"] != "ERROR" || basis["code"] != "invalid_request" ||
		!strings.Contains(wireText(basis["reason"]), old+"0") || fresh.close() != 2 {
		t.Fatalf("foreign observation was not diagnosed: %v", reply)
	}
}

func TestWireJointRejectsReceiverSubstitutionAndRequestRebinding(t *testing.T) {
	for _, tc := range []string{"receiver-substitution", "request-rebinding"} {
		t.Run(tc, func(t *testing.T) {
			s, ref := jointTestSession(t)
			req, first := methodObservation(t, s, ref, "first-query", "First", "first")
			if tc == "request-rebinding" {
				op := wireMap(wireItems(req["bindings"])[0])
				wireMap(op["selector"])["names"] = []string{"(*T).Second"}
			} else {
				_, second := methodObservation(t, s, ref, "second-query", "Second", "second")
				req = jointPair(t, s, ref, first+"0", second+"0", true)
				req["bindings"] = map[string]any{"forged_recv": "shared_receiver", "second_recv": "shared_receiver"}
				wireMap(wireItems(req["constraints"])[1])["bindings"] = []string{"forged_recv", "second_recv"}
			}
			reply := s.exchange(t, req)
			if reply["status"] != "ERROR" || wireMap(reply["basis"])["code"] != "invalid_request" || s.close() != 2 {
				t.Fatalf("expected invalid_request for %s: %v", tc, reply)
			}
		})
	}
}
