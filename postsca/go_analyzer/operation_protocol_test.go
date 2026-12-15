package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
)

func operationRequestFor(directory, symbol string) OperationRequest {
	return OperationRequest{ProtocolVersion: "1.0.0", RequestID: "go-operation-test",
		ProjectRef: OperationProjectRef{Directory: directory, Package: ".", Tags: []string{}},
		Condition: OperationCondition{ID: "called", Kind: "operation", State: "present",
			Binding: OperationBinding{ID: "call", ComponentID: "library", Module: "example.org/operation-control",
				Package: "example.org/operation-control", Symbol: symbol}}}
}

func operationProject(t *testing.T, source string) string {
	t.Helper()
	directory := t.TempDir()
	writeFile(t, filepath.Join(directory, "go.mod"), "module example.org/operation-control\n\ngo 1.26.0\n")
	writeFile(t, filepath.Join(directory, "main.go"), source)
	return directory
}

func TestOperationMethodsUseDeclaredReceiver(t *testing.T) {
	directory := operationProject(t, `package main
type A struct{}
type B struct{ A }
func (*A) Step() {}
func (A) Stop() {}
func main(){ var b B; b.Step(); (*B).Stop(&b) }
`)
	for _, tc := range []struct{ symbol, status string }{
		{"(*A).Step", "TRUE"}, {"(A).Stop", "TRUE"}, {"(B).Step", "FALSE"},
		{"(*B).Stop", "FALSE"}, {"(A).Step", "FALSE"}, {"Stop", "FALSE"},
	} {
		t.Run(tc.symbol, func(t *testing.T) {
			result := checkTypedOperation(operationRequestFor(directory, tc.symbol))
			if result.Status != tc.status || len(result.Basis.Evidence) != 1 {
				t.Fatalf("unexpected result for %s: %+v", tc.symbol, result)
			}
		})
	}
}

func TestOperationProtocolSelectsTypedFunction(t *testing.T) {
	directory := operationProject(t, "package main\nfunc Called() {}\nfunc NotCalled() {}\nfunc main() { Called() }\n")
	request := operationRequestFor(directory, "Called")
	for _, tc := range []struct{ symbol, status, code string }{
		{"Called", "TRUE", "typed_call_present"}, {"NotCalled", "FALSE", "typed_call_absent"},
	} {
		t.Run(tc.symbol, func(t *testing.T) {
			request.Condition.Binding.Symbol = tc.symbol
			result := checkOperation(request)
			if result.Status != tc.status || result.Basis.Code != tc.code || result.RequestID != request.RequestID || result.ProtocolVersion != request.ProtocolVersion {
				t.Fatalf("wrong result: %+v", result)
			}
			if len(result.Basis.Evidence) != 1 {
				t.Fatalf("source proof missing: %+v", result)
			}
			location := result.Basis.Evidence[0]
			raw, err := os.ReadFile(location.File)
			if err != nil {
				t.Fatal(err)
			}
			digest := sha256.Sum256(raw)
			if location.SHA256 != hex.EncodeToString(digest[:]) || location.Line < 1 || location.Column < 1 {
				t.Fatalf("wrong physical source evidence: %+v", location)
			}
			if result.Status == "TRUE" && location.Line != 4 {
				t.Fatalf("must anchor call rather than declaration: %+v", location)
			}
		})
	}
	request.Condition.Binding.Symbol = "Called"
	request.Condition.Binding.Module = "example.org/another-module"
	if result := checkOperation(request); result.Status != "FALSE" {
		t.Fatalf("module identity must be exact: %+v", result)
	}
}

func TestOperationProtocolImportedAliasAndSameName(t *testing.T) {
	directory := operationProject(t, "package main\nimport alias \"example.org/operation-control/lib\"\nfunc Called() {}\nfunc main() { alias.Called() }\n")
	writeFile(t, filepath.Join(directory, "lib", "lib.go"), "package lib\nfunc Called() {}\n")
	request := operationRequestFor(directory, "Called")
	if result := checkOperation(request); result.Status != "FALSE" {
		t.Fatalf("same function name in another package is not a match: %+v", result)
	}
	request.Condition.Binding.Package = "example.org/operation-control/lib"
	if result := checkOperation(request); result.Status != "TRUE" {
		t.Fatalf("typed import alias must resolve to its actual package: %+v", result)
	}
}

func TestOperationProtocolDynamicCallIsUnknown(t *testing.T) {
	directory := operationProject(t, "package main\nfunc Called() {}\nfunc main() { var f func() = Called; f() }\n")
	result := checkOperation(operationRequestFor(directory, "Called"))
	if result.Status != "UNKNOWN" || result.Basis.Code != "dynamic_call_target" || len(result.Basis.Evidence) != 1 {
		t.Fatalf("must not convert an unresolved call into FALSE: %+v", result)
	}
}

func TestOperationProtocolReflectionIsUnknown(t *testing.T) {
	directory := operationProject(t, "package main\nimport \"reflect\"\nfunc Called() {}\nfunc main() { reflect.ValueOf(Called).Call(nil) }\n")
	result := checkOperation(operationRequestFor(directory, "Called"))
	if result.Status != "UNKNOWN" || result.Basis.Code != "dynamic_call_target" || len(result.Basis.Evidence) == 0 {
		t.Fatalf("reflection must not be converted to FALSE: %+v", result)
	}
}

func TestOperationProtocolBuiltinAndConversionAreNotDynamic(t *testing.T) {
	directory := operationProject(t, "package main\nfunc Called() {}\nfunc main() { println(len(string([]byte{'x'}))) }\n")
	result := checkOperation(operationRequestFor(directory, "Called"))
	if result.Status != "FALSE" {
		t.Fatalf("builtins and type conversions cannot invoke the selected function: %+v", result)
	}
}

func TestOperationProtocolPhysicalEvidenceIgnoresLineDirective(t *testing.T) {
	directory := operationProject(t, "package main\nfunc Called() {}\n//line nonexistent.go:500\nfunc main() { Called() }\n")
	result := checkOperation(operationRequestFor(directory, "Called"))
	if result.Status != "TRUE" || len(result.Basis.Evidence) != 1 {
		t.Fatalf("expected typed call: %+v", result)
	}
	location := result.Basis.Evidence[0]
	if filepath.Base(location.File) != "main.go" || location.Line != 4 || location.SHA256 == "" {
		t.Fatalf("must use physical source coordinates: %+v", location)
	}
}

func TestOperationProtocolUnknownStatesDoNotLoadProject(t *testing.T) {
	for _, state := range []string{"reachable", "executed"} {
		request := operationRequestFor("nonexistent-project", "Called")
		request.Condition.State = state
		result := checkOperation(request)
		if result.Status != "UNKNOWN" || result.Basis.Code != "unsupported" {
			t.Fatalf("presence cannot prove %s: %+v", state, result)
		}
	}
}

func TestOperationProtocolPackageLoadFailure(t *testing.T) {
	directory := operationProject(t, "package main\nfunc main() { undefined() }\n")
	result := checkOperation(operationRequestFor(directory, "Called"))
	if result.Status != "ERROR" || result.Basis.Code != "package_load_error" {
		t.Fatalf("invalid Go project is a technical failure, not FALSE: %+v", result)
	}
}

func TestOperationProtocolWireValidation(t *testing.T) {
	request := operationRequestFor("unused-project", "Called")
	request.Condition.State = "reachable"
	valid, err := json.Marshal(request)
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct{ name, input string }{
		{"version", strings.Replace(string(valid), `"1.0.0"`, `"9.0.0"`, 1)},
		{"request_id", strings.Replace(string(valid), `"go-operation-test"`, `""`, 1)},
		{"unknown_field", strings.TrimSuffix(string(valid), "}") + `,"seed":{}}`},
		{"trailing", string(valid) + `{}`},
		{"missing_tags", strings.Replace(string(valid), `,"tags":[]`, "", 1)},
		{"empty_tag", strings.Replace(string(valid), `"tags":[]`, `"tags":[""]`, 1)},
		{"null_tag", strings.Replace(string(valid), `"tags":[]`, `"tags":[null]`, 1)},
		{"invalid_json", `{"request_id":"recoverable",`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var output bytes.Buffer
			if code := runOperationProtocol(strings.NewReader(tc.input), &output); code != 2 {
				t.Fatalf("expected exit 2, got %d: %s", code, output.String())
			}
			var result OperationResponse
			if err := json.Unmarshal(output.Bytes(), &result); err != nil || result.Status != "ERROR" || result.Basis.Code != "invalid_request" {
				t.Fatalf("expected structured invalid request result: %s; %v", output.String(), err)
			}
		})
	}
	var output bytes.Buffer
	if code := runOperationProtocol(bytes.NewReader(valid), &output); code != 0 {
		t.Fatalf("unsupported semantic state should return UNKNOWN with exit 0: %s", output.String())
	}
	var result OperationResponse
	if err := json.Unmarshal(output.Bytes(), &result); err != nil || result.RequestID != request.RequestID {
		t.Fatalf("wire correlation failed: %+v, %v", result, err)
	}
}

func TestOperationProtocolSharedJSONFixture(t *testing.T) {
	raw, err := os.ReadFile(filepath.Join("..", "..", "tests", "fixtures", "analysis", "operation-exchange.json"))
	if err != nil {
		t.Fatal(err)
	}
	var fixture struct {
		Request  OperationRequest  `json:"request"`
		Response OperationResponse `json:"response"`
	}
	if err := json.Unmarshal(raw, &fixture); err != nil {
		t.Fatal(err)
	}
	if err := validateOperationRequest(fixture.Request); err != nil {
		t.Fatal(err)
	}
	if fixture.Request.ProtocolVersion != fixture.Response.ProtocolVersion || fixture.Request.RequestID != fixture.Response.RequestID {
		t.Fatal("shared response must refer to the same protocol and request")
	}
	for _, value := range []any{fixture.Request, fixture.Response} {
		encoded, err := json.Marshal(value)
		if err != nil {
			t.Fatal(err)
		}
		var actual any
		if err := json.Unmarshal(encoded, &actual); err != nil {
			t.Fatal(err)
		}
		var all map[string]any
		if err := json.Unmarshal(raw, &all); err != nil {
			t.Fatal(err)
		}
		key := "response"
		if _, ok := value.(OperationRequest); ok {
			key = "request"
		}
		if !reflect.DeepEqual(actual, all[key]) {
			t.Fatalf("Go round-trip changed shared %s fixture", key)
		}
	}
}
