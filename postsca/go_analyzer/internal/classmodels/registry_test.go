package classmodels

import (
	"bytes"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"example.org/postsca-go-analyzer/internal/testdata/yamlfixture"
)

func TestParserModelSourcesAndDependencyPins(t *testing.T) {
	m, ok := Lookup("yaml.input", "matches_class", "yaml.scanner_pathological_nesting")
	if !ok || m.ID != ModelID || m.Operation.ArgumentIndex != 0 || m.Operation.Symbol != "Unmarshal" {
		t.Fatalf("unexpected model registration: %+v", m)
	}
	if _, ok := Lookup("value.string", "matches_class", m.ClassID); ok {
		t.Fatal("registered class model was selected under another feature")
	}
	root := filepath.Join("..", "..", "..", "..")
	for _, source := range m.Sources {
		raw, err := os.ReadFile(filepath.Join(root, filepath.FromSlash(source.Path)))
		if err != nil || Hash(raw) != source.SHA256 {
			t.Fatalf("source %s: %v; SHA=%s", source.Path, err, Hash(raw))
		}
		if source.Fragment == "" {
			t.Fatal("missing precise source locator")
		}
	}
	files := []SourceFile{}
	for name, raw := range yamlfixture.Sources(t, root) {
		files = append(files, SourceFile{Path: name, SHA256: Hash(raw)})
	}
	if err := m.VerifyDependency(m.Dependency.Module, m.Dependency.Version, "", files); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name, version, replacement string
		files                      []SourceFile
	}{
		{"fixed-version", "v2.2.8", "", files},
		{"replacement", m.Dependency.Version, "/local/copy", files},
		{"missing", m.Dependency.Version, "", files[:len(files)-1]},
		{"extra", m.Dependency.Version, "", append(slices.Clone(files), SourceFile{Path: "extra.go", SHA256: strings.Repeat("0", 64)})},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if m.VerifyDependency(m.Dependency.Module, tc.version, tc.replacement, tc.files) == nil {
				t.Fatal("unsupported implementation admitted")
			}
		})
	}
	changed := slices.Clone(files)
	changed[0].SHA256 = strings.Repeat("0", 64)
	if m.VerifyDependency(m.Dependency.Module, m.Dependency.Version, "", changed) == nil {
		t.Fatal("changed parser source admitted")
	}
}

func TestFiniteWitnessAndConservativeNonmembership(t *testing.T) {
	m := Descriptor()
	w, err := m.WitnessBytes()
	if err != nil {
		t.Fatal(err)
	}
	if len(w) != 1020153 || Hash(w) != "f7c2360761f2b1b5b21152f1d0e068048898a3b46efd14741379d55a50374100" || bytes.Count(w, []byte("\n")) != 51 {
		t.Fatal("not the exact upstream finite witness")
	}
	limit := func(n int64) *int64 { return &n }
	for _, tc := range []struct {
		name, want string
		domain     ByteDomain
	}{
		{"admitted-domain", "TRUE", ByteDomain{Kind: "http_body", Complete: true}},
		{"exact-witness", "TRUE", ByteDomain{Kind: "singleton", Complete: true, Value: w}},
		{"safe-literal", "FALSE", ByteDomain{Kind: "singleton", Complete: true, Value: []byte("key: value\n")}},
		{"unclassified-literal", "UNKNOWN", ByteDomain{Kind: "singleton", Complete: true, Value: []byte("[]")}},
		{"non-ascii", "UNKNOWN", ByteDomain{Kind: "singleton", Complete: true, Value: []byte{0xff}}},
		{"fewer-than-two-bytes", "FALSE", ByteDomain{Kind: "http_body", Complete: true, MaxBytes: limit(1)}},
		{"witness-blocked-not-class-excluded", "UNKNOWN", ByteDomain{Kind: "http_body", Complete: true, MaxBytes: limit(int64(len(w) - 1))}},
		{"known-suffix-excludes-only-witness", "UNKNOWN", ByteDomain{Kind: "http_body", Complete: true, Suffix: []byte("!")}},
		{"known-suffix-preimage", "TRUE", ByteDomain{Kind: "http_body", Complete: true, Suffix: []byte("\n")}},
		{"unknown-domain", "UNKNOWN", ByteDomain{Kind: "unknown"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got := m.Evaluate("feasible", tc.domain)
			if got.Status != tc.want || got.Reason == "" {
				t.Fatalf("expected%s got%+v", tc.want, got)
			}
			if got.Status == "TRUE" && got.Witness == nil {
				t.Fatal("positive membership lacks source-backed witness")
			}
			if got.Witness != nil && got.Witness.ByteLength != len(w) {
				t.Fatal("wrong witness")
			}
		})
	}
}
