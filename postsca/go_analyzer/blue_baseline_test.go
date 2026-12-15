package main

import (
	"context"
	"go/token"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"example.org/postsca-go-analyzer/internal/policyconfig"
	"example.org/postsca-go-analyzer/internal/program"
	"example.org/postsca-go-analyzer/internal/protocol"
	"golang.org/x/tools/go/packages"
)

func TestBlueBaselineRequiresExactLoadedModule(t *testing.T) {
	for _, tc := range []struct {
		name string
		pkg  *packages.Package
	}{
		{"absent package", nil},
		{"missing provenance", &packages.Package{PkgPath: bluePath}},
		{"other version", &packages.Package{PkgPath: bluePath, Module: &packages.Module{Path: bluePath, Version: "v1.0.16"}}},
		{"other module", &packages.Package{PkgPath: bluePath, Module: &packages.Module{Path: "other.example/module", Version: "v1.0.15"}}},
		{"replacement", &packages.Package{PkgPath: bluePath, Module: &packages.Module{Path: bluePath, Version: "v1.0.15", Replace: &packages.Module{Path: "./local"}}}},
		{"main module", &packages.Package{PkgPath: bluePath, Module: &packages.Module{Path: bluePath, Version: "v1.0.15", Main: true}}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			result := blueBaselineFor(nil, []*packages.Package{tc.pkg})
			if result.OK || result.Reason == "" || len(result.Elements) != 0 {
				t.Fatalf("Unproven baseline must not authorize positive or negative membership: %+v", result)
			}
		})
	}
}

func blueBaselineMetadata(directory string) *packages.Package {
	pkg := &packages.Package{PkgPath: bluePath, Fset: token.NewFileSet(),
		Module: &packages.Module{Path: bluePath, Version: "v1.0.15", Dir: directory}}
	for _, name := range []string{"doc.go", "helpers.go", "policies.go", "policy.go", "sanitize.go", "stringwriterwriter_go1.12.go"} {
		pkg.CompiledGoFiles = append(pkg.CompiledGoFiles, filepath.Join(directory, name))
	}
	return pkg
}

func TestBlueBaselineRejectsIncompleteOrUnexpectedCompiledSources(t *testing.T) {
	directory := t.TempDir()
	for _, tc := range []struct {
		name   string
		modify func(*packages.Package)
	}{
		{"missing file", func(p *packages.Package) { p.CompiledGoFiles = p.CompiledGoFiles[1:] }},
		{"extra init file", func(p *packages.Package) {
			p.CompiledGoFiles = append(p.CompiledGoFiles, filepath.Join(directory, "extra.go"))
		}},
		{"source elsewhere", func(p *packages.Package) { p.CompiledGoFiles[0] = filepath.Join(directory, "other", "doc.go") }},
		{"duplicate file", func(p *packages.Package) { p.CompiledGoFiles = append(p.CompiledGoFiles, p.CompiledGoFiles[0]) }},
		{"both build variants", func(p *packages.Package) {
			p.CompiledGoFiles = append(p.CompiledGoFiles, filepath.Join(directory, "stringwriterwriter_ltgo1.12.go"))
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			pkg := blueBaselineMetadata(directory)
			tc.modify(pkg)
			result := blueBaselineFor(nil, []*packages.Package{pkg})
			if result.OK || result.Reason == "" || len(result.Elements) != 0 {
				t.Fatalf("A changed compiled source set must leave baseline unknown: %+v", result)
			}
		})
	}
}

func TestBlueBaselineRejectsChangedSourceBytes(t *testing.T) {
	directory := t.TempDir()
	pkg := blueBaselineMetadata(directory)
	writeFile(t, filepath.Join(directory, "go.mod"), "module example.org/source-check\n\ngo 1.26.0\n")
	if err := os.WriteFile(filepath.Join(directory, "doc.go"), []byte("package bluemonday\n"), 0600); err != nil {
		t.Fatal(err)
	}
	session := program.NewSession(protocol.ProjectRef{Directory: directory, Package: "."})
	initial, _, err := session.Load(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	pkg.Fset, pkg.Syntax = initial[0].Fset, initial[0].Syntax
	result := blueBaselineFor(session, []*packages.Package{pkg})
	if result.OK || !strings.Contains(result.Reason, "differs from the audited") {
		t.Fatalf("Version text cannot substitute for a matching source digest: %+v", result)
	}
}

func TestBlueBaselineDoesNotConfuseNoAttributeDefaultsWithPermissions(t *testing.T) {
	first := policyconfig.UGCElements()
	if len(first) != 72 {
		t.Fatalf("Audited allowlist has 72 entries, got %d", len(first))
	}
	for _, name := range []string{"a", "p", "img", "li", "table", "details", "meter"} {
		if !first[name] {
			t.Errorf("Audited UGCPolicy should include %s", name)
		}
	}
	for _, name := range []string{"style", "select", "option", "script", "body", "custom-element"} {
		if first[name] {
			t.Errorf("No-attribute defaults must not enable %s", name)
		}
	}
	first["style"] = true
	delete(first, "p")
	second := policyconfig.UGCElements()
	if second["style"] || !second["p"] {
		t.Fatal("One policy's additions must not mutate another policy's baseline")
	}
}
