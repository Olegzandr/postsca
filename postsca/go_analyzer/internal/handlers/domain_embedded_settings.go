package handlers

import (
	"crypto/sha256"
	"fmt"
	"go/ast"
	"go/token"
	"go/types"
	"os"
	"path/filepath"
	"strings"
)

type embeddedSetting struct {
	File   string `json:"file"`
	SHA256 string `json:"sha256"`
	Key    string `json:"key"`
}

// Follow one local map[string]bool to an exact embedded JSON decoder. A file
// that happens to contain the same key must not configure a different server.
func (s domainProgram) embeddedConfigBool(expr ast.Expr, locals map[types.Object]domainLocal) (embeddedSetting, bool) {
	index, ok := ast.Unparen(expr).(*ast.IndexExpr)
	if !ok {
		return embeddedSetting{}, false
	}
	variable, ok := ast.Unparen(index.X).(*ast.Ident)
	if !ok {
		return embeddedSetting{}, false
	}
	key, ok := s.stringValue(index.Index)
	info := s.main.pkg.TypesInfo
	obj := info.Uses[variable]
	local, declared := locals[obj]
	if !ok || key == "" || !declared || local.value != nil || types.TypeString(local.typed, nil) != "map[string]bool" {
		return embeddedSetting{}, false
	}
	var decode *ast.CallExpr
	uses := map[*ast.Ident]bool{}
	for _, st := range s.main.decl.Body.List {
		var candidate ast.Expr
		switch st := st.(type) {
		case *ast.ExprStmt:
			candidate = st.X
		case *ast.AssignStmt:
			if len(st.Lhs) == 1 && len(st.Rhs) == 1 {
				candidate = st.Rhs[0]
			}
		}
		call, ok := candidate.(*ast.CallExpr)
		if !ok {
			continue
		}
		if len(call.Args) == 2 && domainCallee(s.main.pkg, call, "encoding/json", "Unmarshal") {
			address, ok := ast.Unparen(call.Args[1]).(*ast.UnaryExpr)
			if !ok || address.Op != token.AND {
				continue
			}
			id, ok := ast.Unparen(address.X).(*ast.Ident)
			if ok && info.Uses[id] == obj {
				if decode != nil || call.Pos() >= variable.Pos() {
					return embeddedSetting{}, false
				}
				decode, uses[id] = call, true
			}
		}
		if len(call.Args) == 1 && (domainCallee(s.main.pkg, call, "net/http", "SetHTTP1") ||
			domainCallee(s.main.pkg, call, "net/http", "SetHTTP2") || domainCallee(s.main.pkg, call, "net/http", "SetUnencryptedHTTP2")) {
			if idx, ok := ast.Unparen(call.Args[0]).(*ast.IndexExpr); ok {
				if id, ok := ast.Unparen(idx.X).(*ast.Ident); ok && info.Uses[id] == obj {
					uses[id] = true
				}
			}
		}
	}
	if decode == nil || !uses[variable] {
		return embeddedSetting{}, false
	}
	for id, target := range info.Uses {
		if target == obj && !uses[id] {
			return embeddedSetting{}, false
		}
	}
	conversion, ok := ast.Unparen(decode.Args[0]).(*ast.CallExpr)
	if !ok || len(conversion.Args) != 1 || !info.Types[conversion.Fun].IsType() ||
		!types.Identical(info.TypeOf(conversion), types.NewSlice(types.Typ[types.Byte])) {
		return embeddedSetting{}, false
	}
	embedded, ok := ast.Unparen(conversion.Args[0]).(*ast.Ident)
	if !ok {
		return embeddedSetting{}, false
	}
	var path string
	source := info.Uses[embedded]
	if v, ok := source.(*types.Var); !ok || v.Parent() != s.main.pkg.Types.Scope() || v.Type() != types.Typ[types.String] {
		return embeddedSetting{}, false
	}
	for id, target := range info.Uses {
		if target == source && id != embedded {
			return embeddedSetting{}, false
		}
	}
	for _, file := range s.main.pkg.Syntax {
		for _, d := range file.Decls {
			decl, ok := d.(*ast.GenDecl)
			if !ok || decl.Tok != token.VAR || len(decl.Specs) != 1 || decl.Doc == nil {
				continue
			}
			spec := decl.Specs[0].(*ast.ValueSpec)
			if len(spec.Names) != 1 || info.Defs[spec.Names[0]] != source || len(spec.Values) != 0 {
				continue
			}
			for _, comment := range decl.Doc.List {
				if arg, ok := strings.CutPrefix(comment.Text, "//go:embed "); ok {
					if path != "" || filepath.Base(arg) != arg || filepath.Ext(arg) != ".json" ||
						strings.ContainsAny(arg, " \t*?[]\\\"'") {
						return embeddedSetting{}, false
					}
					location := s.main.pkg.Fset.PositionFor(comment.Pos(), false)
					path = filepath.Join(filepath.Dir(location.Filename), arg)
				}
			}
		}
	}
	real, err := filepath.EvalSymlinks(path)
	if path == "" || err != nil || real != path {
		return embeddedSetting{}, false
	}
	rel, err := filepath.Rel(s.ref.Directory, path)
	if err != nil || !filepath.IsLocal(rel) {
		return embeddedSetting{}, false
	}
	stat, err := os.Stat(path)
	if err != nil || !stat.Mode().IsRegular() || stat.Size() > 64*1024 {
		return embeddedSetting{}, false
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return embeddedSetting{}, false
	}
	return embeddedSetting{path, fmt.Sprintf("%x", sha256.Sum256(data)), key}, true
}
