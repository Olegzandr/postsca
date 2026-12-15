// Package program supplies the typed build snapshot shared by condition handlers.
package program

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strings"
	"sync"
	"sync/atomic"

	"example.org/postsca-go-analyzer/internal/protocol"
	"golang.org/x/tools/go/packages"
)

// Session lazily loads exactly one project/build reference. Returned package
// metadata is a shared read-only snapshot; handlers must not alter it.
type HTTPInstanceSelection struct {
	RoutePlan []int
	HitIndex  int
	MaxSteps  int
}

type Session struct {
	CallCoverage    bool                   // negotiated call-coverage/1
	HTTPInstance    *HTTPInstanceSelection // one explicit instance selected by the stdio controller
	ParserClasses   bool                   // negotiated parser-class/1; source-pinned parser-dependent classes
	ClassShapes     bool                   // negotiated shape/1; class-domain proofs and feasible checks
	HTTPPaths       bool                   // negotiated http-path/1; old sessions retain the original response contract
	TargetContext   *TargetContext
	BuildParameters map[string]any
	ControlTrials   *ControlTrials

	// Report conflicting static settings separately from unresolved values.
	SearchRepositorySettings bool

	// Supplied observations belong to one open session and are read only after open.
	RunTrace        *RunTrace
	ref             protocol.ProjectRef
	once            sync.Once
	loads           atomic.Uint32
	initWritesOnce  sync.Once
	initSliceWrites initSliceWrites
	initFlagWrites  map[string]token.Pos
	dockerfilePath  string
	dockerfileText  string
	initial         []*packages.Package
	byPath          map[string]*packages.Package
	err             error
	// packages.Load may parse files concurrently. The token.File identity ties
	// each digest to exactly the syntax/positions produced by that parse, even
	// when the same filename is parsed more than once.
	sourcesMu sync.RWMutex
	sources   map[*token.File]string
	// Native sources are not parsed by go/types. Bind them to the snapshot
	// before allowing a later linker result to refine a typed fact.
	nativeInputs map[string][sha256.Size]byte
}

func NewSession(ref protocol.ProjectRef) *Session {
	ref.Tags = slices.Clone(ref.Tags)
	return &Session{ref: ref, sources: map[*token.File]string{}}
}

func (session *Session) Matches(ref protocol.ProjectRef) bool {
	return session != nil && session.ref.Directory == ref.Directory && session.ref.Package == ref.Package && slices.Equal(session.ref.Tags, ref.Tags)
}

// LoadCount counts calls to packages.Load, including failed calls.
func (session *Session) LoadCount() uint32 { return session.loads.Load() }

func (session *Session) Load(ctx context.Context) ([]*packages.Package, map[string]*packages.Package, error) {
	if err := ctx.Err(); err != nil {
		return nil, nil, err
	}
	session.once.Do(func() {
		flags := []string{}
		if len(session.ref.Tags) > 0 {
			flags = append(flags, "-tags="+strings.Join(session.ref.Tags, ","))
		}
		session.loads.Add(1)
		session.initial, session.err = packages.Load(&packages.Config{Context: ctx, Dir: session.ref.Directory,
			Mode: packages.LoadAllSyntax | packages.NeedModule, Tests: false, BuildFlags: flags,
			ParseFile: session.parseFile}, session.ref.Package)
		if session.err != nil {
			return
		}
		loadErrors := []string{}
		session.byPath = map[string]*packages.Package{}
		packages.Visit(session.initial, nil, func(pkg *packages.Package) {
			session.byPath[pkg.PkgPath] = pkg
			for _, item := range pkg.Errors {
				loadErrors = append(loadErrors, item.Error())
			}
		})
		if len(session.initial) == 1 && session.initial[0].Name == "main" && len(session.initial[0].GoFiles) > 0 && session.byPath["flag"] != nil {
			path := filepath.Join(filepath.Dir(session.initial[0].GoFiles[0]), "Dockerfile")
			if stat, err := os.Lstat(path); err == nil && stat.Mode().IsRegular() && stat.Size() <= 1024*1024 {
				if data, err := os.ReadFile(path); err == nil {
					session.dockerfilePath, session.dockerfileText = path, string(data)
				}
			}
		}
		if session.CallCoverage && os.Getenv("GOOS") == "linux" && os.Getenv("CGO_ENABLED") == "0" {
			session.nativeInputs = make(map[string][sha256.Size]byte)
			for _, pkg := range session.byPath {
				for _, file := range pkg.OtherFiles {
					b, err := os.ReadFile(file)
					if err != nil {
						session.nativeInputs = nil
						break
					}
					session.nativeInputs[file] = sha256.Sum256(b)
				}
				if session.nativeInputs == nil {
					break
				}
			}
		}
		if len(session.initial) == 0 {
			loadErrors = append(loadErrors, "No packages were loaded for project_ref.package")
		}
		if len(loadErrors) > 0 {
			sort.Strings(loadErrors)
			session.err = fmt.Errorf("%s", strings.Join(loadErrors, "; "))
		}
	})
	if err := ctx.Err(); err != nil {
		return nil, nil, err
	}
	return session.initial, session.byPath, session.err
}

// Dockerfile returns the recipe captured with this main package.
func (s *Session) Dockerfile() (string, string) { return s.dockerfilePath, s.dockerfileText }

// NativeInputsMatch checks the original assembler, object and header bytes.
func (session *Session) NativeInputsMatch() bool {
	if session.nativeInputs == nil {
		return false
	}
	for file, digest := range session.nativeInputs {
		b, err := os.ReadFile(file)
		if err != nil || sha256.Sum256(b) != digest {
			return false
		}
	}
	return true
}

func (session *Session) parseFile(fset *token.FileSet, filename string, src []byte) (*ast.File, error) {
	if src == nil {
		var err error
		src, err = os.ReadFile(filename)
		if err != nil {
			return nil, err
		}
	}
	// Hash and parse one private copy, never a later read of filename. Match the
	// default parser mode of the pinned golang.org/x/tools/go/packages loader.
	data := make([]byte, len(src))
	copy(data, src)
	digest := sha256.Sum256(data)
	file, err := parser.ParseFile(fset, filename, data, parser.AllErrors|parser.ParseComments)
	if file != nil {
		if tokenFile := fset.File(file.Pos()); tokenFile != nil {
			session.sourcesMu.Lock()
			if session.sources == nil {
				session.sources = map[*token.File]string{}
			}
			session.sources[tokenFile] = hex.EncodeToString(digest[:])
			session.sourcesMu.Unlock()
		}
	}
	return file, err
}

// Evidence binds physical coordinates to the bytes parsed in this Session.
// It never reads the filesystem. A reused Session intentionally describes its
// original parsed snapshot even if a file was later changed or removed.
func (session *Session) Evidence(fset *token.FileSet, pos token.Pos, detail string) (protocol.Evidence, error) {
	if session == nil || fset == nil || !pos.IsValid() {
		return protocol.Evidence{}, fmt.Errorf("source snapshot is unavailable for this position")
	}
	file := fset.File(pos)
	session.sourcesMu.RLock()
	digest, exists := session.sources[file]
	session.sourcesMu.RUnlock()
	if !exists {
		return protocol.Evidence{}, fmt.Errorf("source position does not belong to a file parsed by this Session")
	}
	p := fset.PositionFor(pos, false)
	return protocol.Evidence{File: p.Filename, Line: p.Line, Column: p.Column,
		Detail: detail, SHA256: digest}, nil
}
