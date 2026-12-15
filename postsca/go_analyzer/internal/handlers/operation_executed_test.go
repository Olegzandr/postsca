package handlers

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"example.org/postsca-go-analyzer/internal/program"
	"example.org/postsca-go-analyzer/internal/protocol"
)

// An alias in another package of the dependency can identify an entry counter.
// An application alias of that same type cannot claim it for another module.
func TestOperationExecutedDeclaringModule(t *testing.T) {
	const app = "review.test/app"
	const device = "review.test/device"
	const method = "func (*Device) Begin() {}"
	root := t.TempDir()
	for name, source := range map[string]string{
		"go.mod":            "module " + app + "\n\ngo 1.26\nrequire " + device + " v0.0.0\nreplace " + device + " => ./dep\n",
		"main.go":           "package main\nimport \"" + device + "/api\"\ntype Outside = api.Handle\nfunc main(){ var h Outside; h.Begin() }\n",
		"dep/go.mod":        "module " + device + "\n\ngo 1.26\n",
		"dep/device.go":     "package device\ntype Device struct{}\n" + method + "\n",
		"dep/api/handle.go": "package api\nimport \"" + device + "\"\ntype Handle = device.Device\n",
	} {
		path := filepath.Join(root, name)
		if err := os.MkdirAll(filepath.Dir(path), 0755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte(source), 0644); err != nil {
			t.Fatal(err)
		}
	}
	ref := protocol.ProjectRef{Directory: root, Package: ".", Tags: []string{}}
	session := program.NewSession(ref)
	identity, err := session.TraceIdentity(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	// Empty bodies have an entry block immediately following the opening brace.
	kind := fmt.Sprintf("go-cover:%s/device.go:3.%d", device, strings.IndexByte(method, '{')+2)
	scope := program.CoverageScope{Stream: "go-coverage", Completeness: "complete", EventKinds: []string{kind}}
	scope.Window.Kind = "whole_run"
	doc := &program.TraceDocument{ProtocolVersion: "2.0.0", TargetID: identity.TargetID, SourceID: identity.SourceID,
		RunID: "test-run", BuildID: "sha256:" + strings.Repeat("a", 64), Streams: []string{"go-coverage"}, Coverage: []program.CoverageScope{scope}}
	doc.Provenance.Source = "go.coverage.set/v1"
	// Synthetic counters isolate symbol selection; CLI tests record actual runs.
	session.RunTrace = &program.RunTrace{Document: doc, Expected: identity, BuildID: doc.BuildID, Counters: map[string]uint64{}}
	registry := SessionRegistry()
	for _, hit := range []uint64{0, 1} {
		session.RunTrace.Counters[kind] = hit
		doc.Events = nil
		want := "FALSE"
		if hit == 1 {
			want = "TRUE"
			doc.Events = []program.TraceEvent{{ID: "entry", Stream: "go-coverage", Kind: kind}}
		}
		for _, tc := range []struct{ module, pkg, symbol, status string }{
			{app, app, "(*Outside).Begin", "UNKNOWN"},
			{device, device + "/api", "(*Handle).Begin", want},
			{device, device, "(*Device).Begin", want},
		} {
			t.Run(fmt.Sprintf("%s/count-%d", tc.symbol, hit), func(t *testing.T) {
				req := protocol.ConditionRequest{ProtocolVersion: protocol.Version, RequestID: "run", ProjectRef: ref,
					Condition: protocol.Condition{ID: "executed", Kind: "operation", State: "executed", Binding: protocol.Binding{
						ID: "method", ComponentID: "component", Module: tc.module, Package: tc.pkg, Symbol: tc.symbol}}}
				got := registry.Check(context.Background(), session, req)
				if got.Status != tc.status {
					t.Fatalf("expected %s, got %+v", tc.status, got)
				}
				if tc.module == app {
					if got.Basis.Code != "unsupported" || !strings.Contains(got.Basis.Reason, app) ||
						!strings.Contains(got.Basis.Reason, device) || len(got.Basis.Evidence) != 0 {
						t.Fatalf("foreign counter leaked or no module diagnostic: %+v", got.Basis)
					}
				} else if len(got.Basis.Evidence) != 1 || got.Basis.Evidence[0].File != filepath.Join(root, "dep", "device.go") {
					t.Fatalf("entry must point to the owner's declared method: %+v", got.Basis)
				}
			})
		}
	}
}
