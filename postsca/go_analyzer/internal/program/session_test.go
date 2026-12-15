package program

import (
	"crypto/sha256"
	"encoding/hex"
	"go/token"
	"os"
	"path/filepath"
	"testing"

	"example.org/postsca-go-analyzer/internal/protocol"
)

func TestEvidenceBindsExactParserBytes(t *testing.T) {
	filename := filepath.Join(t.TempDir(), "main.go")
	original := []byte("package main\nfunc Target() {}\nfunc main() { Target() }\n")
	changed := []byte("package main\nfunc Target() {}\nfunc main() {}\n")
	// A parser callback receives its input bytes independently of the current
	// filename contents (e.g. a loader overlay or a concurrent disk edit).
	if err := os.WriteFile(filename, changed, 0600); err != nil {
		t.Fatal(err)
	}
	session := NewSession(protocol.ProjectRef{})
	fset := token.NewFileSet()
	first, err := session.parseFile(fset, filename, original)
	if err != nil {
		t.Fatal(err)
	}
	second, err := session.parseFile(fset, filename, changed)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(filename); err != nil {
		t.Fatal(err)
	}
	for _, test := range []struct {
		position token.Pos
		input    []byte
	}{{first.Pos(), original}, {second.Pos(), changed}, {first.Pos(), original}} {
		location, err := session.Evidence(fset, test.position, "parser input control")
		if err != nil {
			t.Fatal(err)
		}
		digest := sha256.Sum256(test.input)
		if location.SHA256 != hex.EncodeToString(digest[:]) || location.File != filename || location.Line != 1 || location.Column != 1 {
			t.Fatalf("evidence must refer to this exact parse even for the same filename: %+v", location)
		}
	}
}
