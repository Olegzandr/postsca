// Package yamlfixture loads the pinned parser sources for the Go tests.
package yamlfixture

import (
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// Sources uses the HTTP fixture's go.mod and go.sum, including on a cold cache.
func Sources(t *testing.T, root string) map[string][]byte {
	t.Helper()
	const module = "gopkg.in/yaml.v2"
	cmd := exec.CommandContext(t.Context(), "go", "mod", "download", "-json", module)
	cmd.Dir = filepath.Join(root, "tests", "fixtures", "yaml", "http")
	cmd.Env = append(os.Environ(), "GOWORK=off")
	raw, err := cmd.Output()
	if err != nil {
		t.Fatalf("download %s: %v: %s", module, err, raw)
	}
	var dep struct{ Path, Version, Dir, Sum string }
	if err := json.Unmarshal(raw, &dep); err != nil {
		t.Fatal(err)
	}
	if dep.Path != module || dep.Version != "v2.2.7" || dep.Dir == "" || dep.Sum == "" {
		t.Fatalf("unexpected YAML fixture dependency: %+v", dep)
	}
	entries, err := os.ReadDir(dep.Dir)
	if err != nil {
		t.Fatal(err)
	}
	sources := make(map[string][]byte)
	for _, entry := range entries {
		name := entry.Name()
		if !entry.Type().IsRegular() || !strings.HasSuffix(name, ".go") || strings.HasSuffix(name, "_test.go") {
			continue
		}
		data, err := os.ReadFile(filepath.Join(dep.Dir, name))
		if err != nil {
			t.Fatal(err)
		}
		sources[name] = data
	}
	return sources
}
