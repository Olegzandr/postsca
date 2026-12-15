package main

import (
	"context"
	"crypto/sha256"
	"fmt"
	"path/filepath"
	"testing"

	"example.org/postsca-go-analyzer/internal/program"
	"example.org/postsca-go-analyzer/internal/protocol"
	"golang.org/x/tools/go/ssa"
	"golang.org/x/tools/go/ssa/ssautil"
)

func TestLegacyEvidenceUsesParsedSSASnapshot(t *testing.T) {
	dir := t.TempDir()
	file := filepath.Join(dir, "main.go")
	const original = "package main\nfunc Target(){}\n//line unrelated.go:480\nfunc main(){ Target() }\n"
	writeFile(t, filepath.Join(dir, "go.mod"), "module example.org/evidence\n\ngo 1.26.0\n")
	writeFile(t, file, original)
	session := program.NewSession(protocol.ProjectRef{Directory: dir, Package: "."})
	initial, _, err := session.Load(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	prog, pkgs := ssautil.Packages(initial, ssa.SanityCheckFunctions)
	prog.Build()
	main := pkgs[0].Func("main")
	call := calls(main)[0]

	// The later file deliberately has no call and different line positions.
	writeFile(t, file, "package main\nfunc main() {}\n")
	got := (evidenceSource{session, prog.Fset}).at(main, call.Pos(), "typed call", call.String())
	if got.File != file || got.Line != 4 || got.Column != 20 || got.SHA256 != fmt.Sprintf("%x", sha256.Sum256([]byte(original))) {
		t.Fatalf("expected physical location and original digest for SSA call; got %+v", got)
	}
}
