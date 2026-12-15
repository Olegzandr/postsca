package main

import (
	"context"
	"go/parser"
	"go/token"
	"path/filepath"
	"testing"

	"example.org/postsca-go-analyzer/internal/program"
	"example.org/postsca-go-analyzer/internal/snapshotreview"
)

func runSnapshotControl(t *testing.T, name, saved, fresh string) {
	t.Helper()
	result, err := snapshotreview.RunCase(context.Background(), t.TempDir(), name)
	if err != nil {
		t.Fatal(err)
	}
	if result.Status != "passed" || result.ActualSnapshot != saved || result.ActualFresh != fresh || !result.RepeatByteIdentical {
		t.Fatalf("unexpected snapshot control: %+v", result)
	}
	if name == "add_call" || name == "remove_call" {
		if result.OriginalSHA256 == result.ChangedSHA256 {
			t.Fatal("mutation control must actually change the source bytes")
		}
	} else if result.OriginalSHA256 != result.ChangedSHA256 {
		t.Fatal("unchanged source control unexpectedly differs")
	}
	if name == "line_directive" && result.PhysicalCallLine != 7 {
		t.Fatalf("//line must not replace the physical call line: %+v", result)
	}
}

func TestSnapshotAddedCallUsesOriginalParsedBytes(t *testing.T) {
	runSnapshotControl(t, "add_call", "FALSE", "TRUE")
}

func TestSnapshotRemovedCallUsesOriginalParsedBytes(t *testing.T) {
	runSnapshotControl(t, "remove_call", "TRUE", "FALSE")
}

func TestSnapshotUnchangedFileAndRepeatAreConsistent(t *testing.T) {
	runSnapshotControl(t, "unchanged", "TRUE", "TRUE")
}

func TestSnapshotLineDirectiveUsesPhysicalCoordinates(t *testing.T) {
	runSnapshotControl(t, "line_directive", "TRUE", "TRUE")
}

func TestSnapshotRejectsEvidenceOutsideParsedTokenFiles(t *testing.T) {
	source := "package main\nfunc First() {}\nfunc main() { First() }\n"
	directory := operationProject(t, source)
	request := operationRequestFor(directory, "First")
	session := program.NewSession(request.ProjectRef)
	if _, _, err := session.Load(context.Background()); err != nil {
		t.Fatal(err)
	}
	// The physical filename and bytes are identical, but this token.File was
	// never parsed by this Session. A filename-only disk fallback is unsound.
	foreignSet := token.NewFileSet()
	foreignFile, err := parser.ParseFile(foreignSet, filepath.Join(directory, "main.go"), []byte(source), 0)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := session.Evidence(foreignSet, foreignFile.Pos(), "foreign source"); err == nil {
		t.Fatal("foreign token.File must not receive an evidence hash")
	}
	if _, err := session.Evidence(foreignSet, token.NoPos, "missing source"); err == nil {
		t.Fatal("invalid source position must not receive an evidence hash")
	}
}
