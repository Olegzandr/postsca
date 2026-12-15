package main

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
)

func TestBindingsSharedPackageAndReceiverIdentityFixture(t *testing.T) {
	var fixture struct {
		Cases []struct {
			Name     string           `json:"name"`
			Request  OperationRequest `json:"request"`
			Expected struct {
				Status string `json:"status"`
				Code   string `json:"code"`
			} `json:"expected"`
		} `json:"cases"`
	}
	root, err := filepath.Abs(filepath.Join("..", ".."))
	if err != nil {
		t.Fatal(err)
	}
	raw, err := os.ReadFile(filepath.Join(root, "tests", "fixtures", "bindings-operation", "exchange.json"))
	if err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(raw, &fixture); err != nil {
		t.Fatal(err)
	}
	if len(fixture.Cases) != 7 {
		t.Fatal("the shared fixture must retain all module/package/receiver cases")
	}
	for _, test := range fixture.Cases {
		t.Run(test.Name, func(t *testing.T) {
			request := test.Request
			request.ProjectRef.Directory = filepath.Join(root, filepath.FromSlash(request.ProjectRef.Directory))
			if err := validateOperationRequest(request); err != nil {
				t.Fatal(err)
			}
			response := checkOperation(request)
			if response.RequestID != request.RequestID || response.Status != test.Expected.Status || response.Basis.Code != test.Expected.Code {
				t.Fatalf("unexpected registry response: %+v", response)
			}
		})
	}
}
