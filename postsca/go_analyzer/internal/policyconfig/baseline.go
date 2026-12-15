package policyconfig

// This is an audited model of one exact library revision, not an inference
// from the UGCPolicy name. UGCPolicy in policies.go calls AllowLists,
// AllowTables and AllowImages in helpers.go. Their AllowElements/OnElements
// calls populate elsAndAttrs through policy.go. The separate default
// setOfElementsAllowedWithoutAttrs does NOT grant element permissions.
import (
	"fmt"
	"go/ast"
	"path/filepath"
	"sort"
	"strings"

	"example.org/postsca-go-analyzer/internal/program"
	"example.org/postsca-go-analyzer/internal/protocol"
	"golang.org/x/tools/go/packages"
)

const Module = protocol.PolicyModule
const Version = "v1.0.15"
const Factory = "UGCPolicy"
const Setter = "AllowElements"

type Baseline struct {
	OK       bool
	Reason   string
	Elements map[string]bool
	Evidence []protocol.Evidence
}

var blueAuditedSourceHashes = map[string]string{
	"doc.go":                         "3c4334c375bba8304034a8afb44dc0f4f6c9a7e400cab8017c6d28e7444848a5",
	"helpers.go":                     "09e823820f4e53b0a632546861dca69bf2edfed9531595cfb5f5e6bfa5df25ad",
	"policies.go":                    "f4b35a6f6b6924ee96331bfa0d393e8d4ad759ce9e6962776e778a0a61406965",
	"policy.go":                      "99d8572dddecaee1b0f1a3307acc50f4ac20f8a16190f12766c62252df705cf7",
	"sanitize.go":                    "11a58134b78ebb799a85eaa2fc88cf14e54463a7e8cb9a40a746f2e70429b52c",
	"stringwriterwriter_go1.12.go":   "ac296b89b45c8a98f71e172b8bea8f8f359fb98153db417407ad69d6a7f678c4",
	"stringwriterwriter_ltgo1.12.go": "2e1e60ca7ac50478244b6403d914bd476958d87812aeb2baa064cedab7cdf362",
}

func UGCElements() map[string]bool {
	const names = "a abbr acronym area article aside b bdi bdo blockquote br caption cite code col colgroup dd del details dfn div dl dt em figcaption figure h1 h2 h3 h4 h5 h6 hgroup hr i img ins li map mark meter ol p pre progress q rp rt ruby s samp section small span strike strong sub summary sup table tbody td tfoot th thead time tr tt u ul var wbr"
	result := make(map[string]bool)
	for _, name := range strings.Fields(names) {
		result[name] = true
	}
	return result
}

func For(session *program.Session, all []*packages.Package) Baseline {
	decline := func(reason string) Baseline { return Baseline{Reason: reason} }
	var pkg *packages.Package
	for _, candidate := range all {
		if candidate != nil && candidate.PkgPath == Module {
			if pkg != nil {
				return decline("More than one loaded package matches the audited bluemonday identity")
			}
			pkg = candidate
		}
	}
	if pkg == nil || pkg.Module == nil {
		return decline("The typed bluemonday package and its module provenance are not available")
	}
	module := pkg.Module
	if module.Path != Module || module.Version != Version || module.Replace != nil || module.Main {
		return decline("UGCPolicy baseline is audited only for the unreplaced dependency github.com/microcosm-cc/bluemonday@v1.0.15")
	}
	if module.Dir == "" || pkg.Fset == nil {
		return decline("The loaded library has no physical module directory or source positions")
	}
	// Match the complete compiled package, including build-selected writer code.
	// An added production file could add init behavior despite four unchanged
	// core files, so checking only the constructor file would be insufficient.
	files := make(map[string]string)
	for _, path := range pkg.CompiledGoFiles {
		name := filepath.Base(path)
		if _, known := blueAuditedSourceHashes[name]; !known {
			return decline("Compiled bluemonday source is not audited: " + name)
		}
		if filepath.Clean(path) != filepath.Clean(filepath.Join(module.Dir, name)) {
			return decline("Compiled bluemonday source does not belong to the selected module directory: " + path)
		}
		if _, duplicate := files[name]; duplicate {
			return decline("Compiled bluemonday source is listed more than once: " + name)
		}
		files[name] = path
	}
	for _, name := range []string{"doc.go", "helpers.go", "policies.go", "policy.go", "sanitize.go"} {
		if _, present := files[name]; !present {
			return decline("Required audited bluemonday source is not compiled: " + name)
		}
	}
	_, modern := files["stringwriterwriter_go1.12.go"]
	_, legacy := files["stringwriterwriter_ltgo1.12.go"]
	if modern == legacy {
		return decline("Exactly one audited string-writer implementation must be compiled")
	}
	anchors := map[string]string{"policies.go": "UGCPolicy", "policy.go": "AllowElements",
		"helpers.go": "AllowLists", "sanitize.go": "Sanitize"}
	names := make([]string, 0, len(files))
	for name := range files {
		names = append(names, name)
	}
	sort.Strings(names)
	proof := make([]protocol.Evidence, 0, len(names))
	for _, name := range names {
		path := files[name]
		var syntax *ast.File
		for _, file := range pkg.Syntax {
			if filepath.Clean(pkg.Fset.PositionFor(file.Pos(), false).Filename) == filepath.Clean(path) {
				syntax = file
				break
			}
		}
		if syntax == nil {
			return decline("Audited bluemonday file is absent from the loaded syntax: " + name)
		}
		position := syntax.Pos()
		for _, declaration := range syntax.Decls {
			if fn, ok := declaration.(*ast.FuncDecl); ok && fn.Name.Name == anchors[name] {
				position = fn.Pos()
				break
			}
		}
		item, err := session.Evidence(pkg.Fset, position,
			fmt.Sprintf("Audited UGCPolicy allowed-element model, exact non-replaced v1.0.15 source %s", name))
		if err != nil {
			return decline("Cannot identify parsed bluemonday source " + name + ": " + err.Error())
		}
		if item.SHA256 != blueAuditedSourceHashes[name] {
			return decline("Loaded bluemonday source differs from the audited v1.0.15 file: " + name)
		}
		proof = append(proof, item)
	}
	return Baseline{OK: true, Elements: UGCElements(), Evidence: proof,
		Reason: "Complete compiled library sources match the audited UGCPolicy v1.0.15 baseline"}
}
