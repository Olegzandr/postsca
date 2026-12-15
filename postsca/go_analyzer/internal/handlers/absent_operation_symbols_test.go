package handlers

import (
	"context"
	"os"
	"path/filepath"
	"slices"
	"testing"

	"example.org/postsca-go-analyzer/internal/program"
	"example.org/postsca-go-analyzer/internal/protocol"
)

func TestMissingMethodRequiresTwoCompleteInventories(t *testing.T) {
	first := &executableInventory{names: map[string]bool{"main.main": true, "runtime.main": true}}
	second := &executableInventory{names: map[string]bool{"main.main": true, "runtime.main": true}}
	both := []*executableInventory{first, second}
	if !methodMissingInBoth(both, "Authenticate") || methodMissingInBoth(both[:1], "Authenticate") {
		t.Fatal("require two independently inventoried executables")
	}
	second.names[checkerPackage+".(*CertChecker).Authenticate-fm"] = true
	if methodMissingInBoth(both, "Authenticate") {
		t.Fatal("a surviving method wrapper in either executable prevents exclusion")
	}
	delete(first.names, "runtime.main")
	if methodMissingInBoth(both, "CheckCert") {
		t.Fatal("incomplete inventory")
	}
}

func TestAbsentRequestedOperationsUsesResolvedDeclarationsInBothImages(t *testing.T) {
	dir := t.TempDir()
	const pkg = "example.org/fixture"
	for name, contents := range map[string]string{
		"go.mod":     "module " + pkg + "\n\ngo 1.26\n",
		"fixture.go": "package fixture\ntype Widget struct{}\nfunc (*Widget) Visit(){}\nfunc Other(){}\nfunc Generic[T any](){}\n",
	} {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(contents), 0600); err != nil {
			t.Fatal(err)
		}
	}
	session := program.NewSession(protocol.ProjectRef{Directory: dir, Package: "."})
	_, all, err := session.Load(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	req := []protocol.Binding{
		{Module: pkg, Package: pkg, Symbol: "(*Widget).Visit"}, {Module: pkg, Package: pkg, Symbol: "Other"},
		{Module: "other.example/owner", Package: pkg, Symbol: "Other"}, {Module: pkg, Package: pkg, Symbol: "Missing"},
		{Module: pkg, Package: pkg, Symbol: "Generic"},
	}
	normal := &executableInventory{names: map[string]bool{"main.main": true, "runtime.main": true, "other.example/fixture.(*Widget).Visit": true}}
	control := &executableInventory{names: map[string]bool{"main.main": true, "runtime.main": true, pkg + ".Other": true}}
	both := []*executableInventory{normal, control}
	if got := absentRequestedOperations(req, all, nil, both); !slices.Equal(got, [][3]string{{pkg, pkg, "(*Widget).Visit"}}) {
		t.Fatalf("unexpected absence claims: %v", got)
	}
	if got := absentRequestedOperations(req, all, map[string]bool{pkg: true}, both); len(got) != 0 {
		t.Fatalf("renamed symbols supplied an absence claim: %v", got)
	}
	for _, inv := range both {
		inv.names[pkg+".(*Widget).Visit-fm"] = true
		if got := absentRequestedOperations(req, all, nil, both); len(got) != 0 {
			t.Fatalf("a surviving receiver method must veto the proof: %v", got)
		}
		delete(inv.names, pkg+".(*Widget).Visit-fm")
	}
	delete(normal.names, "runtime.main")
	if got := absentRequestedOperations(req, all, nil, both); len(got) != 0 {
		t.Fatal("an incomplete inventory supplied an absence claim")
	}
}
