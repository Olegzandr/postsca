package handlers

import (
	"go/types"
	"path"
	"path/filepath"
	"strings"

	"example.org/postsca-go-analyzer/internal/protocol"
	"golang.org/x/tools/go/packages"
)

// Inspect only the ordinary declarations requested by the active profiles.
// The ordinary image includes surviving inline instances read from DWARF;
// disabling inlining in a second build is an independent veto. A surviving
// symbol can be retained without a call and therefore supplies no positive fact.
func absentRequestedOperations(operations []protocol.Binding, all map[string]*packages.Package, blocked map[string]bool,
	inventories []*executableInventory) [][3]string {
	out := [][3]string{}
	for _, op := range operations {
		p := all[op.Package]
		if p == nil || p.Name == "main" || p.Module == nil || p.Module.Replace != nil || blocked[op.Package] || len(p.OtherFiles) > 0 ||
			strings.Contains(path.Base(op.Package), ".") || strings.ContainsAny(op.Package, "%\"") ||
			strings.IndexFunc(op.Package, func(r rune) bool { return r <= ' ' || r >= 127 }) >= 0 {
			continue
		}
		target := resolveOperationSymbol(p, op)
		fn := target.fn
		if fn == nil || target.specialized || target.openAlias || fn.Pkg() != p.Types ||
			fn.Name() == "init" || fn.Name() == "main" || fn.Signature().TypeParams().Len() != 0 ||
			fn.Signature().RecvTypeParams().Len() != 0 || !ordinaryGoBody(p, fn) {
			continue
		}
		spellings := []string{op.Package + "." + fn.Name()}
		if recv := fn.Signature().Recv(); recv != nil {
			t := types.Unalias(recv.Type())
			if ptr, ok := t.(*types.Pointer); ok {
				t = types.Unalias(ptr.Elem())
			}
			named, ok := t.(*types.Named)
			if !ok || named.TypeArgs().Len() != 0 || named.TypeParams().Len() != 0 {
				continue
			}
			base := named.Obj().Name()
			spellings = []string{op.Package + ".(*" + base + ")." + fn.Name(),
				op.Package + "." + base + "." + fn.Name(), op.Package + ".(" + base + ")." + fn.Name()}
		}
		if missingGoBody(inventories, spellings) {
			out = append(out, [3]string{op.Module, op.Package, op.Symbol})
		}
	}
	return out
}

func missingGoBody(inventories []*executableInventory, spellings []string) bool {
	if len(inventories) != 2 || len(spellings) == 0 {
		return false
	}
	for _, inv := range inventories {
		if inv == nil || !inv.names["main.main"] || !inv.names["runtime.main"] {
			return false
		}
		for name := range inv.names {
			for _, spelling := range spellings {
				if strings.HasPrefix(name, spelling) {
					return false
				}
			}
		}
	}
	return true
}

// certs.go fixes the method set and the interpretation of a CertChecker
// invocation on this version. Never infer absence from a stripped binary.
const checkerPackage = "golang.org/x/crypto/ssh"
const checkerSourceDigest = "8d7cf097ddd40fc63510307c96325df5506f24c502f23baa204a2d7a61604dc7"

func absentOperationSymbols(all map[string]*packages.Package, files map[string]string, inventories []*executableInventory) map[string][]string {
	out := map[string][]string{}
	p := all[checkerPackage]
	if p == nil || p.Module == nil || p.Module.Replace != nil || p.Module.Path != "golang.org/x/crypto" ||
		p.Types == nil || len(p.OtherFiles) != 0 || len(inventories) != 2 {
		return out
	}
	found := false
	for _, path := range p.CompiledGoFiles {
		if filepath.Base(path) == "certs.go" && files[path] == checkerSourceDigest {
			found = true
		}
	}
	if !found {
		return out
	}
	for _, dep := range all {
		for _, f := range dep.Syntax {
			for _, group := range f.Comments {
				for _, c := range group.List {
					if strings.HasPrefix(c.Text, "//go:linkname") && strings.Contains(c.Text, "CertChecker") {
						return out
					}
				}
			}
		}
	}
	obj := p.Types.Scope().Lookup("CertChecker")
	if obj == nil {
		return out
	}
	want := []string{"Authenticate", "CheckCert", "CheckHostKey"}
	ms := types.NewMethodSet(types.NewPointer(obj.Type()))
	if ms.Len() != len(want) {
		return out
	}
	for _, method := range want {
		if ms.Lookup(p.Types, method) == nil {
			return out
		}
	}
	for _, method := range want {
		symbol := "(*CertChecker)." + method
		if methodMissingInBoth(inventories, method) {
			out[checkerPackage] = append(out[checkerPackage], symbol)
		}
	}
	return out
}

func methodMissingInBoth(inventories []*executableInventory, method string) bool {
	if len(inventories) != 2 {
		return false
	}
	for _, inv := range inventories {
		if inv == nil || !inv.names["runtime.main"] || !inv.names["main.main"] {
			return false
		}
		for name := range inv.names {
			if strings.Contains(name, "CertChecker") && strings.Contains(name, method) {
				return false
			}
		}
	}
	return true
}
