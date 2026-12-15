package program

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
)

// SourceID describes the immutable parsed Go sources of the executable and all
// module packages. BuildID independently identifies the complete instrumented
// binary (including standard library, toolchain, build flags, embeds, etc.).
type TraceIdentity struct {
	TargetID string `json:"target_id"`
	SourceID string `json:"snapshot_id"`
}

type TraceEvent struct {
	ID, Kind, Stream string
	Objects          []string
}

type TraceObject struct{ ID, Type string }
type TraceOrder struct{ Before, After string }

type CoverageScope struct {
	Stream, Completeness string
	EventKinds           []string `json:"event_kinds"`
	Window               struct{ Kind, First, Last string }
}

type TraceDocument struct {
	ProtocolVersion string `json:"protocol_version"`
	RunID           string `json:"run_id"`
	BuildID         string `json:"build_id"`
	SourceID        string `json:"snapshot_id"`
	TargetID        string `json:"target_id"`
	Provenance      struct{ Source, Locator string }
	Streams         []string
	Objects         []TraceObject
	Events          []TraceEvent
	Order           []TraceOrder
	Coverage        []CoverageScope
}

type RunTrace struct {
	NativeEvents bool              `json:"-"` // Set after correlating the native capture with this document.
	Counters     map[string]uint64 `json:"-"`
	Document     *TraceDocument    `json:"-"`
	SHA256       string            `json:"-"`
	BuildID      string            `json:"binary_sha256"`
	Expected     TraceIdentity     `json:"-"`
}

var coverageBlock = regexp.MustCompile(`^(.+:[0-9]+\.[0-9]+),[0-9]+\.[0-9]+ [0-9]+ ([0-9]+)$`)

// Bind the exported observations to the original counter output. In particular
// a declared whole-run window cannot establish absence for an uninstrumented block.
func (t *RunTrace) AttachCounters(raw string) error {
	hash := sha256.Sum256([]byte(raw))
	if t.Document == nil || t.Document.Provenance.Locator != "sha256:"+hex.EncodeToString(hash[:]) {
		return fmt.Errorf("coverage bytes differ from trace provenance")
	}
	lines := strings.Split(strings.TrimSpace(strings.ReplaceAll(raw, "\r\n", "\n")), "\n")
	if len(lines) < 2 || lines[0] != "mode: set" {
		return fmt.Errorf("expected Go set-mode coverage blocks")
	}
	counters := map[string]uint64{}
	for _, line := range lines[1:] {
		match := coverageBlock.FindStringSubmatch(line)
		if match == nil {
			return fmt.Errorf("malformed Go coverage block")
		}
		kind := "go-cover:" + match[1]
		if _, seen := counters[kind]; seen {
			return fmt.Errorf("duplicate coverage block start")
		}
		n, err := strconv.ParseUint(match[2], 10, 1)
		if err != nil {
			return fmt.Errorf("Go set-mode coverage counter must be 0 or 1, got %q", match[2])
		}
		counters[kind] = n
	}
	t.Counters = counters
	return nil
}

func (s *Session) TraceIdentity(ctx context.Context) (TraceIdentity, error) {
	initial, packages, err := s.Load(ctx)
	if err != nil || len(initial) != 1 || initial[0].Name != "main" {
		return TraceIdentity{}, err
	}
	parts := []string{}
	for _, pkg := range packages {
		if pkg.Module == nil {
			continue
		}
		for _, file := range pkg.Syntax {
			p, err := s.Evidence(pkg.Fset, file.Pos(), "")
			if err != nil {
				return TraceIdentity{}, err
			}
			parts = append(parts, pkg.PkgPath+"/"+filepath.Base(p.File)+"@"+p.SHA256)
		}
	}
	slices.Sort(parts)
	raw, err := json.Marshal(parts)
	if err != nil {
		return TraceIdentity{}, err
	}
	digest := sha256.Sum256(raw)
	return TraceIdentity{initial[0].PkgPath, "sha256:" + hex.EncodeToString(digest[:])}, nil
}
