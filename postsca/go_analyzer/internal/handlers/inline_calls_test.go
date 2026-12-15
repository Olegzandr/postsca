package handlers

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"testing"

	"example.org/postsca-go-analyzer/internal/program"
	"example.org/postsca-go-analyzer/internal/protocol"
	"golang.org/x/tools/go/packages"
)

func TestLinkedInlineCallRequiresUniqueTypedSite(t *testing.T) {
	dir := t.TempDir()
	const mod = "example.org/fixture"
	for path, source := range map[string]string{
		"go.mod":             "module " + mod + "\n\ngo 1.26\n",
		"main.go":            "package main\nimport \"example.org/fixture/client\"\nfunc main(){println(client.Single(7),client.Twice(3))}\n",
		"convert/convert.go": "package convert\nfunc Count(v int) int { return v >> 5 + v }\n",
		"client/convert.go": `package client
import "example.org/fixture/convert"
//go:noinline
func Single(v int) int { return convert.Count(v) }
//go:noinline
func Twice(v int) int { return convert.Count(v) + convert.Count(2*v) }
func Unused(v int) int { return convert.Count(v) }
`,
	} {
		full := filepath.Join(dir, path)
		if err := os.MkdirAll(filepath.Dir(full), 0755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(full, []byte(source), 0600); err != nil {
			t.Fatal(err)
		}
	}
	t.Setenv("GOOS", "linux")
	t.Setenv("GOARCH", "amd64")
	t.Setenv("CGO_ENABLED", "0")
	t.Setenv("GOWORK", "off")
	t.Setenv("GOFLAGS", "-mod=readonly")
	ref := protocol.ProjectRef{Directory: dir, Package: "."}
	s := program.NewSession(ref)
	_, all, err := s.Load(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	target := protocol.Binding{Module: mod, Package: mod + "/convert", Symbol: "Count"}
	names := map[string]bool{target.Package + ".Count": true}
	build := func(flags ...string) *executableInventory {
		out := filepath.Join(t.TempDir(), "program")
		args := append([]string{"build", "-o", out}, flags...)
		cmd := exec.Command("go", append(args, ".")...)
		cmd.Dir = dir
		if data, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("%v: %s", err, data)
		}
		image, err := inventoryELF(out, names)
		if err != nil {
			t.Fatal(err)
		}
		return image
	}
	normal, control := build(), build("-gcflags=all=-l")
	ops := []protocol.Binding{target}
	sites := typedInlineCalls(s, ops, all, nil, normal, control)
	if len(sites) != 1 || sites[0].Site.Function != mod+"/client.Single" || sites[0].Site.Line != 4 ||
		sites[0].Site.SHA256 == "" || sites[0].Site.Column < 1 {
		t.Fatalf("unexpected inline call sites: %+v", sites)
	}
	if got := typedInlineCalls(s, ops, all, map[string]bool{target.Package: true}, normal, control); len(got) != 0 {
		t.Fatal("blocked package produced a call site")
	}
	if got := typedInlineCalls(s, ops, all, nil, control, normal); len(got) != 0 {
		t.Fatal("a retained symbol alone produced a call site")
	}
	t.Run("dependency caller ownership", func(t *testing.T) {
		path := mod + "/client"
		caller := *all[path]
		// Exercise package ownership independently with the same typed call and ELF.
		owner := &packages.Module{Path: path, Version: "v1.2.0", Dir: filepath.Join(dir, "client")}
		caller.Module = owner
		pkgs := map[string]*packages.Package{path: &caller, target.Package: all[target.Package]}
		sites := typedInlineCalls(s, ops, pkgs, nil, normal, control)
		want := inlineModule{Path: path, Version: "v1.2.0", File: "convert.go"}
		if len(sites) != 1 || sites[0].CallerModule == nil || *sites[0].CallerModule != want {
			t.Fatalf("missing dependency-bound site: %+v", sites)
		}
		owner.Replace = &packages.Module{Dir: dir}
		if got := typedInlineCalls(s, ops, pkgs, nil, normal, control); len(got) != 0 {
			t.Fatal("replacement gave a version-bound call")
		}
		owner.Replace = nil
		owner.Dir = filepath.Join(dir, "elsewhere")
		if got := typedInlineCalls(s, ops, pkgs, nil, normal, control); len(got) != 0 {
			t.Fatal("file outside the caller module gave a version-bound call")
		}
	})
}
