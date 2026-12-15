package handlers

import (
	"context"
	"crypto/sha256"
	"debug/elf"
	"fmt"
	"go/types"
	"io"
	"maps"
	"os"
	"os/exec"
	"path"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"example.org/postsca-go-analyzer/internal/program"
	"example.org/postsca-go-analyzer/internal/protocol"
	"golang.org/x/tools/go/packages"
)

// A package-level Go function can reach reflection, an interface or an indirect
// Go call only after a reference to its declaration. Check references as well as
// calls, including initializers and the declaring package. The separate link
// check accounts for opaque native code and linker retention. Either check alone
// can miss a route (in particular, inlined calls can have no ELF symbol).
func unreferencedLinkedFunction(ctx context.Context, s *program.Session, req protocol.ConditionRequest,
	all map[string]*packages.Package, target *types.Func) *protocol.ConditionResponse {
	owner := all[req.Condition.Binding.Package]
	recv := target.Signature().Recv()
	bindingName := target.Name()
	if recv != nil {
		if (req.Condition.State != "executed" && req.Condition.State != "reachable") || target.Signature().RecvTypeParams().Len() != 0 {
			return nil
		}
		bindingName = "(" + types.TypeString(recv.Type(), func(*types.Package) string { return "" }) + ")." + target.Name()
	}
	if target.Name() == "init" || target.Name() == "main" ||
		target.Signature().TypeParams().Len() != 0 || owner == nil || owner.Name == "main" ||
		owner.Module == nil || owner.Module.Replace != nil || !ordinaryGoBody(owner, target) ||
		target.Pkg() != owner.Types || bindingName != req.Condition.Binding.Symbol ||
		strings.ContainsAny(owner.PkgPath, "%\"") || strings.Contains(path.Base(owner.PkgPath), ".") ||
		strings.IndexFunc(owner.PkgPath, func(r rune) bool { return r <= ' ' || r >= 127 }) >= 0 ||
		all["plugin"] != nil || all["runtime/cgo"] != nil || linknameGap(all, target) != "" ||
		os.Getenv("GOOS") != "linux" || os.Getenv("CGO_ENABLED") != "0" ||
		os.Getenv("GOFLAGS") != "-mod=readonly" || os.Getenv("GOWORK") != "off" {
		return nil
	}
	roots, _, err := s.Load(ctx)
	if err != nil || len(roots) != 1 || !executableRoot(roots) {
		return nil
	}
	survey := callSurvey{}
	files := map[string]string{}
	for _, name := range slices.Sorted(maps.Keys(all)) {
		p := all[name]
		if p.PkgPath == "unsafe" { // intrinsic package with no compiled source
			continue
		}
		if p.TypesInfo == nil || len(p.Syntax) == 0 || len(p.Syntax) != len(p.CompiledGoFiles) {
			return nil
		}
		// Method values, promoted methods and interface calls need not import
		// the declaring package. Inspect even unrelated packages for methods
		// of the same name; a possible use keeps the result open.
		client := recv != nil || p == owner || p.Imports[owner.PkgPath] != nil
		if client {
			for _, obj := range p.TypesInfo.Uses {
				if f, ok := obj.(*types.Func); ok && (f.Origin() == target ||
					recv != nil && f.Name() == target.Name() && f.Signature().Recv() != nil) {
					return nil
				}
			}
			survey.packages = append(survey.packages, name)
		}
		for index, file := range p.Syntax {
			ev, err := s.Evidence(p.Fset, file.Pos(), "Checked typed references, including function and method values")
			if err != nil {
				return nil
			}
			files[ev.File] = ev.SHA256
			if client && (recv == nil || index == 0) {
				ev.Function = name + ".<source-scope>"
				survey.scope = append(survey.scope, ev)
			}
		}
	}
	// Use the selected toolchain and read-only module configuration inherited
	// from GoRunner. Build the normal executable without executing it.
	tmp, err := os.MkdirTemp("", "postsca-linked-function-")
	if err != nil {
		return nil
	}
	defer os.RemoveAll(tmp)
	binary := filepath.Join(tmp, "app")
	args := []string{"build", "-o", binary}
	if len(req.ProjectRef.Tags) != 0 {
		args = append(args, "-tags="+strings.Join(req.ProjectRef.Tags, ","))
	}
	args = append(args, req.ProjectRef.Package)
	timed, cancel := context.WithTimeout(ctx, 45*time.Second)
	defer cancel()
	baseline := buildArchives(timed, req.ProjectRef, all)
	if baseline == nil || !parsedFilesMatch(files) || !s.NativeInputsMatch() {
		return nil
	}
	cmd := exec.CommandContext(timed, "go", args...)
	cmd.Dir = req.ProjectRef.Directory
	if cmd.Run() != nil || !maps.Equal(baseline, buildArchives(timed, req.ProjectRef, all)) ||
		!parsedFilesMatch(files) || !s.NativeInputsMatch() || timed.Err() != nil {
		return nil
	}
	artifact, err := elf.Open(binary)
	if err != nil {
		return nil
	}
	defer artifact.Close()
	symbols, err := artifact.Symbols()
	if err != nil || artifact.Type != elf.ET_EXEC {
		return nil
	}
	mainSeen, runtimeSeen := false, false
	symbolPart := owner.PkgPath + "." + target.Name()
	if recv != nil {
		// Also catches retained method wrappers and indirect/reflection
		// entry points. A same-named method elsewhere is inconclusive.
		symbolPart = "." + target.Name()
	}
	for _, sym := range symbols {
		if strings.Contains(sym.Name, symbolPart) {
			return nil
		}
		if elf.ST_TYPE(sym.Info) == elf.STT_FUNC && sym.Section != elf.SHN_UNDEF {
			mainSeen = mainSeen || sym.Name == "main.main"
			runtimeSeen = runtimeSeen || sym.Name == "runtime.main"
		}
	}
	if !mainSeen || !runtimeSeen {
		return nil
	}
	contents, err := os.Open(binary)
	if err != nil {
		return nil
	}
	defer contents.Close()
	hash := sha256.New()
	if _, err = io.Copy(hash, contents); err != nil || timed.Err() != nil {
		return nil
	}
	r := protocol.Result(req, "FALSE", "typed_call_absent", fmt.Sprintf(
		"No typed reference to %s in the inspected source scope of the %d-package executable graph. "+
			"The selected Linux executable also has no linked symbol for it (ELF SHA-256 %x; checked %d parsed files).",
		target.FullName(), len(all), hash.Sum(nil), len(files)))
	r.Basis.CallCoverage = survey.receipt(req.Condition.Binding, &r.Basis.Evidence, []protocol.ReceiverInventory{})
	if ev := sshServerAbsence(s, owner, target, all, files, symbols); ev != nil {
		r.Basis.Evidence = append(r.Basis.Evidence, *ev)
		if queue := sshQueueAbsence(s, owner, all, symbols); queue != nil {
			r.Basis.Evidence = append(r.Basis.Evidence, *queue)
		}
	}
	return &r
}

// In this audited package NewServerConn is the only public server entry.
// It calls serverHandshake, which creates newServerTransport before accepting
// authentication callbacks. Pin the complete compiled package, not just its
// version string. This receipt supplements the typed reference and ELF proof.
func sshServerAbsence(s *program.Session, owner *packages.Package, target *types.Func,
	all map[string]*packages.Package, files map[string]string, symbols []elf.Symbol) *protocol.Evidence {
	const pkg = "golang.org/x/crypto/ssh"
	if owner.PkgPath != pkg || owner.Module.Path != "golang.org/x/crypto" ||
		owner.Module.Version != "v0.24.0" || target.Name() != "NewServerConn" ||
		target.Signature().Recv() != nil || len(owner.OtherFiles) != 0 {
		return nil
	}
	digest := sha256.New()
	for _, file := range slices.Sorted(slices.Values(owner.CompiledGoFiles)) {
		fmt.Fprintf(digest, "%s %s\n", filepath.Base(file), files[file])
	}
	const audited = "ad87c8af67fe27483c1af8353c35cb376910846b1117314974ace07f9630aaf8"
	if fmt.Sprintf("%x", digest.Sum(nil)) != audited {
		return nil
	}
	for _, p := range all {
		if p.Imports["unsafe"] == nil {
			continue
		}
		for _, file := range p.Syntax {
			for _, group := range file.Comments {
				for _, c := range group.List {
					if strings.HasPrefix(c.Text, "//go:linkname") && strings.Contains(c.Text, pkg+".") {
						return nil
					}
				}
			}
		}
	}
	for _, sym := range symbols {
		if strings.HasPrefix(sym.Name, pkg+".") && (strings.Contains(sym.Name, ".serverHandshake") ||
			strings.Contains(sym.Name, ".serverAuthenticate") || strings.Contains(sym.Name, ".newServerTransport")) {
			return nil
		}
	}
	ev, err := s.Evidence(owner.Fset, target.Pos(), "ssh_server_transport_absent/v1; package SHA-256 "+audited)
	if err != nil {
		return nil
	}
	ev.Function = pkg + ".NewServerConn"
	return &ev
}

// Requires the server absence receipt for this same executable and audited
// source digest. In v0.24.0, Dial is the only in-package user of NewClientConn.
// NewClient wraps an existing Conn and never constructs the handshake transport.
// Both roles allocate the queue through newHandshakeTransport. Source references
// (including function values) and retained ELF code are independent vetoes.
func sshQueueAbsence(s *program.Session, owner *packages.Package, all map[string]*packages.Package, symbols []elf.Symbol) *protocol.Evidence {
	client := owner.Types.Scope().Lookup("NewClientConn")
	dial := owner.Types.Scope().Lookup("Dial")
	queue := owner.Types.Scope().Lookup("newHandshakeTransport")
	if client == nil || dial == nil || queue == nil {
		return nil
	}
	for _, p := range all {
		if p == owner || p.Imports[owner.PkgPath] == nil {
			continue
		}
		for _, obj := range p.TypesInfo.Uses {
			if obj == client || obj == dial {
				return nil
			}
		}
	}
	for _, sym := range symbols {
		name, ok := strings.CutPrefix(sym.Name, owner.PkgPath+".")
		if ok && (strings.HasPrefix(name, "Dial") || strings.HasPrefix(name, "NewClientConn") ||
			strings.Contains(name, ".clientHandshake") || strings.HasPrefix(name, "newClientTransport") ||
			strings.Contains(name, "handshakeTransport") || strings.HasPrefix(name, "newHandshakeTransport")) {
			return nil
		}
	}
	ev, err := s.Evidence(owner.Fset, queue.Pos(), "ssh_key_exchange_queue_absent/v1; "+
		"no external typed reference to ssh.Dial or ssh.NewClientConn; "+
		"no linked client entry, client handshake or shared handshake transport in the server-checked ELF")
	if err != nil {
		return nil
	}
	ev.Function = owner.PkgPath + ".newHandshakeTransport"
	return &ev
}

// Retrieve metadata only. No files are parsed or type-checked a second time.
// Compare selected files to the typed snapshot and content-addressed compiler
// archives on both sides of the build (includes, embeds and native objects
// participate in Go's build actions). Stray new files must not change the graph.
func buildArchives(ctx context.Context, ref protocol.ProjectRef, original map[string]*packages.Package) map[string]string {
	cfg := &packages.Config{Context: ctx, Dir: ref.Directory,
		Mode: packages.LoadImports | packages.NeedDeps | packages.NeedExportFile}
	if len(ref.Tags) > 0 {
		cfg.BuildFlags = []string{"-tags=" + strings.Join(ref.Tags, ",")}
	}
	roots, err := packages.Load(cfg, ref.Package)
	if err != nil || len(roots) != 1 {
		return nil
	}
	archives := make(map[string]string, len(original))
	valid := true
	packages.Visit(roots, func(p *packages.Package) bool {
		old := original[p.PkgPath]
		if old == nil || len(p.Errors) != 0 || p.ExportFile == "" && p.PkgPath != "unsafe" ||
			!slices.Equal(p.CompiledGoFiles, old.CompiledGoFiles) || !slices.Equal(p.OtherFiles, old.OtherFiles) {
			valid = false
			return false
		}
		archives[p.PkgPath] = p.ExportFile
		return true
	}, nil)
	if !valid || len(archives) != len(original) {
		return nil
	}
	return archives
}

func parsedFilesMatch(files map[string]string) bool {
	for file, digest := range files {
		contents, err := os.ReadFile(file)
		if err != nil || fmt.Sprintf("%x", sha256.Sum256(contents)) != digest {
			return false
		}
	}
	return true
}
