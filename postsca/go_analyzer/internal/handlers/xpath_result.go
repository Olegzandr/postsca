package handlers

import (
	"go/types"

	"example.org/postsca-go-analyzer/internal/program"
	"example.org/postsca-go-analyzer/internal/protocol"
	"golang.org/x/tools/go/packages"
)

// build.go assigns comparison callbacks to logicalQuery.Do. In operator.go
// the callback table's result type is bool. A panic or an invocation that
// never occurs produces no result; this contract does not witness either
// reachability or the particular boolean value.
func xpathResultContract(s *program.Session, p *packages.Package, fn *types.Func) *protocol.Evidence {
	const pkg = "github.com/antchfx/xpath"
	const digest = "6efc7cdf3f9c9f2628157ad51b9d388dd01aa02f0c65241664faeb4977751e2b"
	if p == nil || p.Module == nil || p.Module.Path != pkg || p.PkgPath != pkg || p.Module.Version != "v1.2.4" ||
		p.Module.Replace != nil || p.IllTyped || len(p.OtherFiles) != 0 || len(p.Syntax) != len(p.CompiledGoFiles) ||
		fn.FullName() != "(*"+pkg+".logicalQuery).Select" {
		return nil
	}
	files := map[string]string{}
	for _, file := range p.Syntax {
		e, err := s.Evidence(p.Fset, file.Pos(), "compiled XPath source")
		if err != nil {
			return nil
		}
		files[e.File] = e.SHA256
	}
	if packageDigest(p, files) != digest {
		return nil
	}
	e, err := s.Evidence(p.Fset, fn.Pos(), "xpath_logical_result_type/v1: For a library-constructed logicalQuery, normal completion of its comparison yields a boolean. This does not establish selection, completion or a true result. Compiled package SHA-256 "+digest)
	if err != nil {
		return nil
	}
	e.Function = fn.FullName()
	return &e
}
