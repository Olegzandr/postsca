package handlers

import "testing"

func TestLimiterOrderLinknameScope(t *testing.T) {
	for _, tt := range []struct {
		pkg, directive string
		block          bool
	}{
		{"net/http", "//go:linkname cloneURL", false},
		{"net/http", "//go:linkname badServeHTTP net/http.serverHandler.ServeHTTP", false},
		{"net/http", "//go:linkname MaxBytesReader other.alias", true},
		{"net/http", "//go:linkname maxBytesReader", true},
		{"net/http", "//go:linkname alias net/http.globalOptionsHandler.ServeHTTP", true},
		{"example.org/app", "//go:linkname alias net/http.MaxBytesHandler", true},
		{"example.org/app", "//go:linkname alias net/http.other", true},
		{"example.org/app", "//go:linkname alias other.MaxBytesReader", false},
	} {
		if got := blocksLimiterOrder(tt.pkg, tt.directive); got != tt.block {
			t.Errorf("%s %q: blocked = %v, want %v", tt.pkg, tt.directive, got, tt.block)
		}
	}
}

func TestExecutableScopeExactOwnerAndBothBuilds(t *testing.T) {
	const pkg = "golang.org/x/net/http2"
	normal := &executableInventory{names: map[string]bool{pkg + ".init": true,
		"vendor/" + pkg + ".ServeConn": true, "net/http.(*http2Server).ServeConn": true}}
	control := &executableInventory{names: map[string]bool{pkg + ".init.0": true}}
	if !onlyInitialization(pkg, normal, control) {
		t.Fatal("another implementation was attributed to this module")
	}
	control.names[pkg+".(*Server).ServeConn"] = true
	if onlyInitialization(pkg, normal, control) {
		t.Fatal("a retained implementation in the control must veto the receipt")
	}
}

func TestNormalizationTableConstructionDoesNotConsumeText(t *testing.T) {
	const pkg = "golang.org/x/text/unicode/norm"
	inv := &executableInventory{names: map[string]bool{pkg + ".newNfcTrie": true, pkg + ".newNfkcTrie": true}}
	if !onlyInitialization(pkg, inv) {
		t.Fatal("the audited pure constructors do not advance an iterator")
	}
	inv.names[pkg+".nextComposed"] = true
	if onlyInitialization(pkg, inv) {
		t.Fatal("iterator helper must prevent the package proof")
	}
}
