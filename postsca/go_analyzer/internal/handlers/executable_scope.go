package handlers

import (
	"context"
	"crypto/sha256"
	"debug/buildinfo"
	"debug/dwarf"
	"debug/elf"
	"fmt"
	"maps"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"runtime/debug"
	"slices"
	"strings"
	"time"

	"example.org/postsca-go-analyzer/internal/program"
	"example.org/postsca-go-analyzer/internal/protocol"
	"golang.org/x/tools/go/packages"
)

// The approved initializers of these exact compiled sources only set up
// defaults/tables/debug flags. No initializer processes application input.
type packageModel struct{ module, version, digest string }

var runtimePackages = map[string]packageModel{
	"golang.org/x/net/html":           {"golang.org/x/net", "v0.7.0", "602aca62d0d3c3cd99c40f003a15ea5af08a51aed2d89c6b4cbd564e2284d7c1"},
	"golang.org/x/net/http2":          {"golang.org/x/net", "v0.28.0", "f9cf3bb104c239f9032c74feea1b8ae8ac95ca7f4f97fb6cf20b7d7933175129"},
	"golang.org/x/net/http/httpproxy": {"golang.org/x/net", "v0.28.0", "16f4e5b3962d06b8a716b7e4f3a22255677954daa8fc44bd295ecf62f71245fe"},
	"golang.org/x/net/idna":           {"golang.org/x/net", "v0.28.0", "4128e4b041b575b41834cf48b052542222037b022c4a2dfb02513d72501e233a"},
	"golang.org/x/text/unicode/norm":  {"golang.org/x/text", "v0.17.0", "f1cc70224748f08100fd878c117bac6dbab9290c4e52787fa2bf34b4e512fee4"},
}

type executableInventory struct {
	digest      string
	names       map[string]bool
	readerSites []string
	readerBody  bool
	inlineCalls map[inlineCall]bool
}

// Module ownership, unlike symbol spelling, distinguishes a dependency from
// a standard-library or nested-module implementation of a similar API.
func imageModules(info *debug.BuildInfo, root, module string) []string {
	if info == nil || info.GoVersion != runtime.Version() || info.Path != root ||
		info.Main.Path != module || module == "" || info.Main.Replace != nil {
		return nil
	}
	owners := map[string]bool{module: true}
	for _, dep := range info.Deps {
		if dep == nil || dep.Path == "" || dep.Version == "" || dep.Replace != nil || owners[dep.Path] {
			return nil
		}
		owners[dep.Path] = true
	}
	return slices.Sorted(maps.Keys(owners))
}

type inlineCall struct {
	caller, callee, file string
	line                 int
}

func inventoryELF(path string, requested map[string]bool) (*executableInventory, error) {
	f, err := elf.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	if f.Type != elf.ET_EXEC {
		return nil, fmt.Errorf("not an ELF executable")
	}
	symbols, err := f.Symbols()
	if err != nil {
		return nil, err
	}
	names := map[string]bool{}
	readerBody := false
	for _, sym := range symbols {
		if elf.ST_TYPE(sym.Info) == elf.STT_FUNC && sym.Section != elf.SHN_UNDEF {
			names[sym.Name] = true
			if strings.HasPrefix(sym.Name, "net/http.MaxBytesReader") {
				readerBody = true
			}
		}
	}
	if !names["main.main"] || !names["runtime.main"] {
		return nil, fmt.Errorf("missing executable roots")
	}
	d, err := f.DWARF()
	if err != nil {
		return nil, err
	}
	r := d.Reader()
	origins := map[dwarf.Offset]string{}
	type frame struct {
		origin dwarf.Offset
		parent dwarf.Offset
		line   int64
		offset dwarf.Offset
		source string
	}
	var inline []frame
	var stack []dwarf.Offset
	var lines *dwarf.LineReader
	for {
		e, err := r.Next()
		if err != nil {
			return nil, err
		}
		if e == nil {
			break
		}
		if e.Tag == 0 {
			if len(stack) == 0 {
				return nil, fmt.Errorf("invalid DWARF nesting")
			}
			stack = stack[:len(stack)-1]
			continue
		}
		var parent dwarf.Offset
		if len(stack) > 0 {
			parent = stack[len(stack)-1]
		}
		switch e.Tag {
		case dwarf.TagCompileUnit:
			lines = nil
			if len(requested) != 0 {
				lines, err = d.LineReader(e)
				if err != nil {
					return nil, err
				}
			}
		case dwarf.TagSubprogram:
			name, _ := e.Val(dwarf.AttrName).(string)
			origins[e.Offset] = name
			parent = e.Offset
			ranges, err := d.Ranges(e)
			if err != nil {
				return nil, err
			}
			if len(ranges) > 0 && name != "" {
				names[name] = true
			}
		case dwarf.TagInlinedSubroutine:
			offset, ok := e.Val(dwarf.AttrAbstractOrigin).(dwarf.Offset)
			if !ok {
				return nil, fmt.Errorf("unresolved inline origin")
			}
			line, _ := e.Val(dwarf.AttrCallLine).(int64)
			var source string
			if index, ok := e.Val(dwarf.AttrCallFile).(int64); ok && lines != nil && index > 0 {
				files := lines.Files()
				if index < int64(len(files)) && files[index] != nil {
					source = filepath.Clean(files[index].Name)
				}
			}
			inline = append(inline, frame{offset, parent, line, e.Offset, source})
			parent = offset
		}
		if e.Children {
			stack = append(stack, parent)
		}
	}
	var readerSites []string
	sites := map[inlineCall]bool{}
	for _, site := range inline {
		name := origins[site.origin]
		if name == "" {
			return nil, fmt.Errorf("unresolved inline declaration")
		}
		names[name] = true
		if requested[name] && site.source != "" && site.line > 0 && origins[site.parent] != "" {
			r.Seek(site.offset)
			entry, err := r.Next()
			if err != nil || entry == nil {
				return nil, fmt.Errorf("unreadable inline entry at %d", site.offset)
			}
			ranges, err := d.Ranges(entry)
			if err != nil {
				return nil, err
			}
			if slices.ContainsFunc(ranges, func(v [2]uint64) bool { return v[0] < v[1] }) {
				sites[inlineCall{origins[site.parent], name, site.source, int(site.line)}] = true
			}
		}
		if name == "net/http.MaxBytesReader" {
			readerSites = append(readerSites, fmt.Sprintf("%s:%d", origins[site.parent], site.line))
		}
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	return &executableInventory{fmt.Sprintf("%x", sha256.Sum256(raw)), names, readerSites, readerBody, sites}, nil
}

func onlyInitialization(pkg string, inventories ...*executableInventory) bool {
	for _, inv := range inventories {
		for name := range inv.names {
			rest, ok := strings.CutPrefix(name, pkg+".")
			if !ok || rest == "init" || rest == "init.0" {
				continue
			}
			// In the pinned v0.17.0 tables these two constructors return
			// &nfcTrie{} and &nfkcTrie{}. Neither accepts or processes text.
			if pkg == "golang.org/x/text/unicode/norm" && (rest == "newNfcTrie" || rest == "newNfkcTrie") {
				continue
			}
			return false
		}
	}
	return true
}

func packageDigest(p *packages.Package, files map[string]string) string {
	h := sha256.New()
	for _, path := range slices.Sorted(slices.Values(p.CompiledGoFiles)) {
		fmt.Fprintf(h, "%s %s\n", filepath.Base(path), files[path])
	}
	return fmt.Sprintf("%x", h.Sum(nil))
}

// Each family is a distinct implementation in the reviewed source content.
// In particular, DOM parsing does not include tokenizer-only use, and using
// norm.Form need not run an iterator. The digest covers all compiled Go files.
type executionFamily struct {
	pkg, module string
	digests     []string
	symbols     []string
}

// These hashes cover every compiled Go source in the package. At these
// revisions server.go creates the SSH server connection and invokes its
// authentication callbacks; mux.go and channel.go create and dispatch every
// SSH channel and global response queue. In x/net/http2, both ServeConn
// and the TLS/upgrade adapters enter serveConn to create a serverConn.
const sshTransportSources = "4ff0b69ea7fee37a80f2a32b341ab4d4fa94eacebc74942c32f8926779216658"

// In x/net v0.34.0 server.go builds the serverConn in serveConn. In
// transport.go both client entry paths use ClientConn and its read loop.
// Framer is also used directly by other transports and is not an endpoint.
const http2Sources034 = "e80a3fdc949c205447ac3de5e05d7a611fe920d406b33e94205c22db795f40e4"

var executionFamilies = map[string]executionFamily{
	"ssh_rsa_parser": {"golang.org/x/crypto/ssh", "golang.org/x/crypto", []string{sshTransportSources},
		[]string{"parseRSA"}},
	"ssh_dsa_parser": {"golang.org/x/crypto/ssh", "golang.org/x/crypto", []string{sshTransportSources},
		[]string{"parseDSA"}},
	"ssh_server_auth": {"golang.org/x/crypto/ssh", "golang.org/x/crypto", []string{sshTransportSources},
		[]string{"NewServerConn", "(*connection).serverHandshake", "(*connection).serverAuthenticate", "newServerTransport"}},
	"ssh_channel_mux": {"golang.org/x/crypto/ssh", "golang.org/x/crypto", []string{sshTransportSources},
		[]string{"newMux", "(*mux).", "(*channel).", "(*extChannel).", "extChannel."}},
	"http2_server": {"golang.org/x/net/http2", "golang.org/x/net", []string{"fe2a9e5d20061d05c337ca44ed7b54b4d7112b6ea0303edb2a3578ccc991697a", http2Sources034},
		[]string{"(*Server).ServeConn", "(*Server).serveConn", "(*serverConn)."}},
	"http2_client": {"golang.org/x/net/http2", "golang.org/x/net", []string{http2Sources034},
		[]string{"(*Transport).RoundTrip", "(*Transport).NewClientConn", "(*Transport).newClientConn", "(*ClientConn).", "(*clientConnReadLoop)."}},
	"html_dom_parse": {"golang.org/x/net/html", "golang.org/x/net", []string{"4a694d2ed767331254e09bbca1191987757bac86a2d20094ed721972043d42bc"},
		[]string{"Parse", "ParseFragment", "ParseWithOptions", "ParseFragmentWithOptions", "(*parser).parse", "(*parser).addText", "(*parser).fosterParent"}},
	"html_render": {"golang.org/x/net/html", "golang.org/x/net", []string{"4a694d2ed767331254e09bbca1191987757bac86a2d20094ed721972043d42bc"},
		[]string{"Render", "render", "render1", "childTextNodesAreLiteral"}},
	"norm_iter": {"golang.org/x/text/unicode/norm", "golang.org/x/text", []string{"f1cc70224748f08100fd878c117bac6dbab9290c4e52787fa2bf34b4e512fee4"},
		[]string{"(*Iter).Init", "(*Iter).InitString", "(*Iter).Next"}},
}

func familyAbsent(model executionFamily, inventories []*executableInventory) bool {
	if len(inventories) != 2 || len(model.symbols) == 0 {
		return false
	}
	for _, inv := range inventories {
		if inv == nil || !inv.names["main.main"] || !inv.names["runtime.main"] {
			return false
		}
		for name := range inv.names {
			rest, ok := strings.CutPrefix(name, model.pkg+".")
			if !ok {
				continue
			}
			for _, symbol := range model.symbols {
				if strings.HasPrefix(rest, symbol) {
					return false
				}
			}
		}
	}
	return true
}

// ExecutableScope binds both an ordinary build and an inlining-disabled control
// to the same already type-checked graph. An inconclusive check produces no fact.
func ExecutableScope(s *program.Session, ref protocol.ProjectRef, operations []protocol.Binding) (map[string]any, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 120*time.Second)
	defer cancel()
	roots, all, err := s.Load(ctx)
	if err != nil || len(roots) != 1 || !executableRoot(roots) || !s.Matches(ref) ||
		runtime.Version() != "go1.26.10" || os.Getenv("GOOS") != "linux" || os.Getenv("GOARCH") != "amd64" ||
		os.Getenv("CGO_ENABLED") != "0" || os.Getenv("GOFLAGS") != "-mod=readonly" || os.Getenv("GOWORK") != "off" ||
		all["plugin"] != nil || all["runtime/cgo"] != nil {
		return nil, fmt.Errorf("unsupported or incomplete executable scope")
	}
	files := map[string]string{}
	blocked := map[string]bool{}
	limiterBlocked := false
	checkedPackages := map[string]bool{}
	for pkg := range runtimePackages {
		checkedPackages[pkg] = true
	}
	for _, family := range executionFamilies {
		checkedPackages[family.pkg] = true
	}
	for _, op := range operations {
		checkedPackages[op.Package] = true
	}
	for _, p := range all {
		if p.PkgPath == "unsafe" {
			continue
		}
		if p.IllTyped || p.TypesInfo == nil || len(p.Syntax) == 0 || len(p.Syntax) != len(p.CompiledGoFiles) {
			return nil, fmt.Errorf("incomplete typed package")
		}
		for _, f := range p.Syntax {
			ev, err := s.Evidence(p.Fset, f.Pos(), "compiled source")
			if err != nil {
				return nil, err
			}
			files[ev.File] = ev.SHA256
			for _, group := range f.Comments {
				for _, c := range group.List {
					if !strings.HasPrefix(c.Text, "//go:linkname") {
						continue
					}
					if blocksLimiterOrder(p.PkgPath, c.Text) {
						limiterBlocked = true
					}
					// A local declaration can be exported under an unrelated
					// linker name without spelling its own package in the directive.
					if checkedPackages[p.PkgPath] {
						blocked[p.PkgPath] = true
					}
					for pkg := range checkedPackages {
						if strings.Contains(c.Text, pkg+".") {
							blocked[pkg] = true
						}
					}
					if strings.Contains(c.Text, "golang.org/x/net/proxy.") {
						blocked["golang.org/x/net/proxy"] = true
					}
					if strings.Contains(c.Text, "net/http.") && strings.Contains(strings.ToLower(c.Text), "maxbytes") {
						blocked["net/http"] = true
					}
				}
			}
		}
	}
	archives := buildArchives(ctx, ref, all)
	if archives == nil || !parsedFilesMatch(files) || !s.NativeInputsMatch() {
		return nil, fmt.Errorf("snapshot mismatch before link")
	}
	dir, err := os.MkdirTemp("", "postsca-executable-scope-")
	if err != nil {
		return nil, err
	}
	defer os.RemoveAll(dir)
	var inventories []*executableInventory
	var moduleLists [][]string
	requested := map[string]bool{}
	for _, op := range operations {
		requested[op.Package+"."+op.Symbol] = true
	}
	for _, disableInline := range []bool{false, true} {
		path := filepath.Join(dir, "app")
		args := []string{"build", "-o", path}
		if disableInline {
			args = append(args, "-gcflags=all=-l")
		}
		if len(ref.Tags) > 0 {
			args = append(args, "-tags="+strings.Join(ref.Tags, ","))
		}
		cmd := exec.CommandContext(ctx, "go", append(args, ref.Package)...)
		cmd.Dir = ref.Directory
		if err := cmd.Run(); err != nil {
			return nil, fmt.Errorf("build control: %w", err)
		}
		inv, err := inventoryELF(path, requested)
		if err != nil {
			return nil, err
		}
		inventories = append(inventories, inv)
		info, _ := buildinfo.ReadFile(path)
		if roots[0].Module != nil {
			moduleLists = append(moduleLists, imageModules(info, roots[0].PkgPath, roots[0].Module.Path))
		}
	}
	if !maps.Equal(archives, buildArchives(ctx, ref, all)) || !parsedFilesMatch(files) || !s.NativeInputsMatch() {
		return nil, fmt.Errorf("snapshot mismatch after link")
	}
	closed := map[string]string{}
	for pkg, model := range runtimePackages {
		p := all[pkg]
		if blocked[pkg] || !onlyInitialization(pkg, inventories...) {
			continue
		}
		if p == nil {
			closed[pkg] = "absent"
			continue
		}
		if p.Module != nil && p.Module.Path == model.module && p.Module.Version == model.version && p.Module.Replace == nil &&
			len(p.OtherFiles) == 0 && packageDigest(p, files) == model.digest {
			closed[pkg] = model.digest
		}
	}
	const proxy = "golang.org/x/net/proxy"
	if all[proxy] == nil && !blocked[proxy] && onlyInitialization(proxy, inventories...) {
		closed[proxy] = "absent"
	}
	var order map[string]any
	families := map[string]any{}
	for name, family := range executionFamilies {
		p := all[family.pkg]
		if p == nil || blocked[family.pkg] || p.Module == nil || p.Module.Replace != nil ||
			p.Module.Path != family.module || len(p.OtherFiles) > 0 {
			continue
		}
		digest := packageDigest(p, files)
		if !slices.Contains(family.digests, digest) || !familyAbsent(family, inventories) {
			continue
		}
		families[name] = map[string]any{"package": family.pkg, "package_sha256": digest, "symbols": family.symbols}
	}
	if !limiterBlocked {
		order = limiterOrder(all, files, inventories[0], inventories[1])
	}
	absent := absentRequestedOperations(operations, all, blocked, inventories)
	packageFiles := map[string]map[string]string{}
	for _, op := range absent {
		pkg := all[op[1]]
		if _, ok := packageFiles[op[1]]; ok || pkg.Module.Dir == "" {
			continue
		}
		members := map[string]string{}
		for _, file := range pkg.CompiledGoFiles {
			name, err := filepath.Rel(pkg.Module.Dir, file)
			if err != nil || !filepath.IsLocal(name) || files[file] == "" {
				members = nil
				break
			}
			members[filepath.ToSlash(name)] = files[file]
		}
		if len(members) > 0 {
			packageFiles[op[1]] = members
		}
	}
	compiled := map[string][]string{}
	for pkg, p := range all {
		if p.Module == nil || p.Module.Main || p.Module.Replace != nil || len(p.OtherFiles) > 0 || len(p.CompiledGoFiles) == 0 {
			continue
		}
		names := []string{packageDigest(p, files)}
		for _, file := range p.CompiledGoFiles {
			member, err := filepath.Rel(p.Module.Dir, file)
			if err != nil || !filepath.IsLocal(member) || files[file] == "" {
				names = nil
				break
			}
			names = append(names, filepath.ToSlash(member))
		}
		if names != nil {
			compiled[pkg] = names
		}
	}
	proof := map[string]any{"elf_sha256": inventories[0].digest, "no_inline_elf_sha256": inventories[1].digest,
		"compiled_package_members": compiled,
		"packages_checked":         len(all), "files_checked": len(files), "closed_packages": closed, "limiter_order": order,
		"absent_operations": absent, "operation_package_files": packageFiles,
		"inline_calls":    typedInlineCalls(s, operations, all, blocked, inventories[0], inventories[1]),
		"absent_families": families, "absent_symbols": absentOperationSymbols(all, files, inventories)}
	if len(moduleLists) == 2 && len(moduleLists[0]) > 0 && slices.Equal(moduleLists[0], moduleLists[1]) {
		proof["linked_module_inventory"] = map[string]any{"root": roots[0].PkgPath, "main": roots[0].Module.Path,
			"modules": moduleLists[0]}
	}
	if sites := hostEntrySites(s, all, operations, blocked); len(sites) > 0 {
		proof["host_entry_calls"] = sites
	}
	if sites := outboundURLHosts(s, all, operations, blocked, inventories[0], inventories[1]); len(sites) > 0 {
		proof["outbound_url_hosts"] = sites
	}
	return proof, nil
}
