package main

import (
	"bytes"
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"example.org/postsca-go-analyzer/internal/handlers"
	"example.org/postsca-go-analyzer/internal/program"
	"example.org/postsca-go-analyzer/internal/protocol"
)

type recordingHandler struct {
	capabilities []protocol.Capability
	calls        int
}

func (h *recordingHandler) Capabilities() []protocol.Capability { return h.capabilities }

func (h *recordingHandler) Check(_ context.Context, _ *program.Session, req protocol.ConditionRequest) protocol.ConditionResponse {
	h.calls++
	return protocol.ConditionResponse{
		ProtocolVersion: "1.0.0", RequestID: req.RequestID, Status: "TRUE",
		Basis: protocol.Basis{Code: "test_handler", Reason: "Test handler called", Evidence: []protocol.Evidence{}},
	}
}

func testCapability(t *testing.T, raw string) protocol.Capability {
	t.Helper()
	var capability protocol.Capability
	if err := json.Unmarshal([]byte(raw), &capability); err != nil {
		t.Fatal(err)
	}
	return capability
}

func TestRegistryCapabilitiesComeFromHandlers(t *testing.T) {
	handler := &recordingHandler{capabilities: []protocol.Capability{
		testCapability(t, `{"handler_id":"test.handler","kind":"operation","state":"present","binding":{"symbol":{"form":"go_function","names":["First"]}}}`),
	}}
	registry, err := handlers.NewRegistry(handler)
	if err != nil {
		t.Fatal(err)
	}
	if got := registry.Capabilities(); !reflect.DeepEqual(got, handler.capabilities) {
		t.Fatalf("registry must publish the registered capabilities: %#v", got)
	}
	if handler.calls != 0 {
		t.Fatal("capability discovery must not execute the handler")
	}
}

func TestRegistryMatchesOneCompleteCapability(t *testing.T) {
	handler := &recordingHandler{capabilities: []protocol.Capability{
		testCapability(t, `{"handler_id":"test.handler","kind":"operation","state":"present","binding":{"symbol":{"form":"go_function","names":["First"]}}}`),
		testCapability(t, `{"handler_id":"test.handler","kind":"operation","state":"reachable","binding":{"symbol":{"form":"go_function","names":["Second"]}}}`),
	}}
	registry, err := handlers.NewRegistry(handler)
	if err != nil {
		t.Fatal(err)
	}
	request := operationRequestFor("does-not-exist", "Second")
	session := program.NewSession(request.ProjectRef)
	result := registry.Check(context.Background(), session, request)
	if result.Status != "UNKNOWN" || result.Basis.Code != "unsupported" || result.RequestID != request.RequestID {
		t.Fatalf("must not combine present from one capability and Second from another: %+v", result)
	}
	if handler.calls != 0 {
		t.Fatal("unsupported tuple must not execute a handler")
	}
	for _, tc := range []struct{ state, symbol string }{{"present", "First"}, {"reachable", "Second"}} {
		request.Condition.State = tc.state
		request.Condition.Binding.Symbol = tc.symbol
		result = registry.Check(context.Background(), session, request)
		if result.Status != "TRUE" || result.Basis.Code != "test_handler" {
			t.Fatalf("an explicitly advertised whole tuple must match: %+v", result)
		}
	}
	if handler.calls != 2 {
		t.Fatalf("expected two supported calls, got %d", handler.calls)
	}
}

func TestRegistryAmbiguousHandlersDoNotChooseFirst(t *testing.T) {
	first := &recordingHandler{capabilities: []protocol.Capability{
		testCapability(t, `{"handler_id":"test.first","kind":"operation","state":"present","binding":{"symbol":{"form":"go_function"}}}`),
	}}
	second := &recordingHandler{capabilities: []protocol.Capability{
		testCapability(t, `{"handler_id":"test.second","kind":"operation","state":"present","binding":{"symbol":{"form":"go_function"}}}`),
	}}
	registry, err := handlers.NewRegistry(first, second)
	if err != nil {
		t.Fatal(err)
	}
	request := operationRequestFor("does-not-exist", "First")
	result := registry.Check(context.Background(), program.NewSession(request.ProjectRef), request)
	if result.Status != "ERROR" || result.RequestID != request.RequestID {
		t.Fatalf("multiple matching handlers must be a controlled error: %+v", result)
	}
	if first.calls != 0 || second.calls != 0 {
		t.Fatal("ambiguous selection must not execute either handler")
	}
}

func TestRegistryUnsupportedRequestDoesNotLoadProject(t *testing.T) {
	request := operationRequestFor(filepath.Join(t.TempDir(), "absent"), "First")
	request.Condition.State = "reachable"
	result := handlers.DefaultRegistry().Check(context.Background(), program.NewSession(request.ProjectRef), request)
	if result.Status != "UNKNOWN" || result.Basis.Code != "unsupported" || result.RequestID != request.RequestID {
		t.Fatalf("unsupported must be decided before attempting to load absent project: %+v", result)
	}
}

func TestRegistrySessionHonorsCancellation(t *testing.T) {
	directory := operationProject(t, "package main\nfunc First() {}\nfunc main() { First() }\n")
	request := operationRequestFor(directory, "First")
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	result := handlers.DefaultRegistry().Check(ctx, program.NewSession(request.ProjectRef), request)
	if result.Status != "ERROR" || result.RequestID != request.RequestID || !strings.Contains(strings.ToLower(result.Basis.Reason), "cancel") {
		t.Fatalf("a canceled project load cannot produce an observation: %+v", result)
	}
}

func TestRegistryCapabilitiesJSONQuery(t *testing.T) {
	input := `{"protocol_version":"1.0.0","request_id":"discovery-1","query":"capabilities"}`
	var output bytes.Buffer
	if code := runCapabilitiesProtocol(strings.NewReader(input), &output); code != 0 {
		t.Fatalf("capabilities query failed (%d): %s", code, output.String())
	}
	var result struct {
		ProtocolVersion string                `json:"protocol_version"`
		RequestID       string                `json:"request_id"`
		Status          string                `json:"status"`
		Capabilities    []protocol.Capability `json:"capabilities"`
	}
	if err := json.Unmarshal(output.Bytes(), &result); err != nil {
		t.Fatal(err)
	}
	if result.ProtocolVersion != "1.0.0" || result.RequestID != "discovery-1" || result.Status != "OK" {
		t.Fatalf("incorrect discovery correlation: %+v", result)
	}
	if !reflect.DeepEqual(result.Capabilities, handlers.DefaultRegistry().Capabilities()[:1]) {
		t.Fatal("legacy discovery must publish the representable registered selector")
	}
	if len(result.Capabilities) != 1 || result.Capabilities[0].Kind != "operation" || result.Capabilities[0].State != "present" {
		t.Fatalf("default registry must not claim unimplemented reachable support: %+v", result.Capabilities)
	}
}

func TestRegistryCapabilitiesRejectsInvalidQuery(t *testing.T) {
	for _, input := range []string{
		`{"protocol_version":"9.0.0","request_id":"invalid","query":"capabilities"}`,
		`{"protocol_version":"1.0.0","request_id":"invalid","query":"all"}`,
		`{"protocol_version":"1.0.0","request_id":"","query":"capabilities"}`,
		`{"protocol_version":"1.0.0","request_id":"invalid","query":"capabilities","extra":true}`,
		`{"protocol_version":"1.0.0","request_id":"invalid","query":"capabilities"}{}`,
	} {
		var output bytes.Buffer
		if code := runCapabilitiesProtocol(strings.NewReader(input), &output); code != 2 {
			t.Fatalf("expected discovery failure, got exit %d: %s", code, output.String())
		}
		var result map[string]any
		if err := json.Unmarshal(output.Bytes(), &result); err != nil || result["status"] != "ERROR" {
			t.Fatalf("invalid query must produce structured diagnostic: %s (%v)", output.String(), err)
		}
	}
}

func TestRegistrySharedCapabilitiesFixture(t *testing.T) {
	raw, err := os.ReadFile(filepath.Join("..", "..", "tests", "fixtures", "analysis", "capabilities-exchange.json"))
	if err != nil {
		t.Fatal(err)
	}
	var fixture struct {
		Request  json.RawMessage `json:"request"`
		Response json.RawMessage `json:"response"`
	}
	if err := json.Unmarshal(raw, &fixture); err != nil {
		t.Fatal(err)
	}
	var output bytes.Buffer
	if code := runCapabilitiesProtocol(bytes.NewReader(fixture.Request), &output); code != 0 {
		t.Fatalf("shared discovery request failed (%d): %s", code, output.String())
	}
	var actual, expected any
	if err := json.Unmarshal(output.Bytes(), &actual); err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(fixture.Response, &expected); err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(actual, expected) {
		t.Fatalf("shared Python/Go capabilities fixture differs:\nactual=%s\nexpected=%s", output.String(), fixture.Response)
	}
}

func TestRegistrySharedCapabilityMatchingFixture(t *testing.T) {
	raw, err := os.ReadFile(filepath.Join("..", "..", "tests", "fixtures", "analysis", "capability-matching.json"))
	if err != nil {
		t.Fatal(err)
	}
	var fixture struct {
		Capabilities []protocol.Capability `json:"capabilities"`
		Cases        []struct {
			State      string   `json:"state"`
			Symbol     string   `json:"symbol"`
			HandlerIDs []string `json:"handler_ids"`
		} `json:"cases"`
		IdentifierCases []struct {
			Symbol  string `json:"symbol"`
			Matches bool   `json:"matches"`
		} `json:"identifier_cases"`
	}
	if err := json.Unmarshal(raw, &fixture); err != nil {
		t.Fatal(err)
	}
	for _, capability := range fixture.Capabilities {
		if err := protocol.ValidateCapability(capability); err != nil {
			t.Fatal(err)
		}
	}
	for _, tc := range fixture.Cases {
		t.Run(tc.State+"/"+tc.Symbol, func(t *testing.T) {
			request := operationRequestFor("not-loaded", tc.Symbol)
			request.Condition.State = tc.State
			actual := []string{}
			for _, capability := range fixture.Capabilities {
				if capability.Matches(request.Condition) {
					actual = append(actual, capability.HandlerID)
				}
			}
			if !reflect.DeepEqual(actual, tc.HandlerIDs) {
				t.Fatalf("whole-capability matching differs from shared fixture: actual=%v expected=%v", actual, tc.HandlerIDs)
			}
		})
	}
	productionCapability := handlers.DefaultRegistry().Capabilities()[0]
	for _, tc := range fixture.IdentifierCases {
		t.Run("identifier/"+tc.Symbol, func(t *testing.T) {
			request := operationRequestFor("not-loaded", tc.Symbol)
			if actual := productionCapability.Matches(request.Condition); actual != tc.Matches {
				t.Fatalf("symbol selection differs from shared Python/Go fixture: %q actual=%v expected=%v", tc.Symbol, actual, tc.Matches)
			}
		})
	}
}

func TestRegistryRejectsDuplicateCapabilityRows(t *testing.T) {
	capability := testCapability(t, `{"handler_id":"test.handler","kind":"operation","state":"present","binding":{"symbol":{"form":"go_function"}}}`)
	handler := &recordingHandler{capabilities: []protocol.Capability{capability, capability}}
	if _, err := handlers.NewRegistry(handler); err == nil {
		t.Fatal("duplicate capability rows must fail registration rather than appear in discovery")
	}
}

func TestRegistryCannotCheckAnotherSession(t *testing.T) {
	request := operationRequestFor("request-project", "First")
	other := request.ProjectRef
	other.Directory = "another-project"
	result := handlers.DefaultRegistry().Check(context.Background(), program.NewSession(other), request)
	if result.Status != "ERROR" || result.Basis.Code != "invalid_session" || result.RequestID != request.RequestID {
		t.Fatalf("a selected handler must use the requested project session: %+v", result)
	}
}

func TestRegistryOneHandlerHasOneIdentity(t *testing.T) {
	handler := &recordingHandler{capabilities: []protocol.Capability{
		testCapability(t, `{"handler_id":"test.first","kind":"operation","state":"present","binding":{"symbol":{"form":"go_function","names":["First"]}}}`),
		testCapability(t, `{"handler_id":"test.second","kind":"operation","state":"present","binding":{"symbol":{"form":"go_function","names":["Second"]}}}`),
	}}
	if _, err := handlers.NewRegistry(handler); err == nil {
		t.Fatal("one Go handler must not appear under different identities in Python discovery")
	}
}

func TestRegistryProgramSessionReusesTypedLoad(t *testing.T) {
	directory := operationProject(t, "package main\nfunc First() {}\nfunc main() { First() }\n")
	request := operationRequestFor(directory, "First")
	session := program.NewSession(request.ProjectRef)
	initial, byPath, err := session.Load(context.Background())
	if err != nil || len(initial) != 1 || len(byPath) != 1 {
		t.Fatalf("cannot load small test project: initial=%d packages=%d error=%v", len(initial), len(byPath), err)
	}
	second, secondByPath, err := session.Load(context.Background())
	if err != nil || len(second) != 1 || second[0] != initial[0] || secondByPath[initial[0].PkgPath] != byPath[initial[0].PkgPath] {
		t.Fatalf("handlers must reuse the same typed package snapshot: %v", err)
	}
}
