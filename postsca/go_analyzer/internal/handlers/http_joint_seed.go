package handlers

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"go/token"
	"go/types"
	"slices"
	"sort"

	"example.org/postsca-go-analyzer/internal/program"
	"example.org/postsca-go-analyzer/internal/protocol"
)

func (m *httpPath) newObject(kind string) *httpObject {
	m.objectCount++
	return &httpObject{id: fmt.Sprintf("object/%d", m.objectCount), kind: kind, fields: map[string]httpValue{}, routes: map[string]httpValue{}}
}

// Values and frames keep the actual parameter/capture assignment of this
// invocation. Sorting names avoids map-order identity and memory addresses.
type seedVisited struct {
	files     *token.FileSet
	functions map[*httpFunction]bool
	objects   map[*httpObject]bool
}

func (f *httpFunction) sourceID(files *token.FileSet) string {
	return fmt.Sprintf("%s@%s", f.name, files.PositionFor(f.bodyPos(), false))
}
func seedValue(v httpValue, seen *seedVisited) any {
	out := map[string]any{"kind": v.kind, "bytes": base64.StdEncoding.EncodeToString([]byte(v.text)), "origin": v.origin, "identity": v.identity, "suffix": base64.StdEncoding.EncodeToString([]byte(v.suffix)), "truth": v.truth, "handler_func": v.handlerFunc}
	if v.object != nil {
		out["object"] = v.object.id
		out["object_kind"] = v.object.kind
		if !seen.objects[v.object] {
			seen.objects[v.object] = true
			fields := map[string]any{}
			for name, value := range v.object.fields {
				fields[name] = seedValue(value, seen)
			}
			out["fields"] = fields
			delete(seen.objects, v.object)
		}
	}
	if v.reader != nil {
		out["reader_exhausted"] = v.reader.exhausted
	}
	if v.fn != nil {
		out["function"] = v.fn.sourceID(seen.files)
		if !seen.functions[v.fn] {
			seen.functions[v.fn] = true
			out["captures"] = seedEnv(v.fn.captures, seen)
			if v.fn.receiver != nil {
				out["receiver"] = seedValue(*v.fn.receiver, seen)
			}
			delete(seen.functions, v.fn)
		}
	}
	return out
}
func seedEnv(env httpEnv, seen *seedVisited) []protocol.HTTPSeedNamedValue {
	values := []protocol.HTTPSeedNamedValue{}
	for name, cell := range env {
		if name == nil || cell == nil {
			continue
		}
		pkg := ""
		if name.Pkg() != nil {
			pkg = name.Pkg().Path()
		}
		raw, _ := json.Marshal(seedValue(cell.value, seen))
		position := seen.files.PositionFor(name.Pos(), false)
		values = append(values, protocol.HTTPSeedNamedValue{Name: fmt.Sprintf("%s/%s@%s", pkg, name.Name(), position), Value: string(raw)})
	}
	sort.Slice(values, func(i, j int) bool { return values[i].Name < values[j].Name })
	return values
}
func (m *httpPath) captureSeed(receiver *httpValue) *protocol.HTTPExecutionSeed {
	seed := &protocol.HTTPExecutionSeed{Model: m.inputModel(), Scope: m.hit.scope, PathID: m.pathID(),
		Call: m.hit.chain[len(m.hit.chain)-1], Chain: slices.Clone(m.hit.chain), Frames: []protocol.HTTPSeedFrame{}, Route: m.route,
		Arguments: []protocol.HTTPSeedArgument{}, ArgumentSites: slices.Clone(m.hit.argumentPoints), Domains: []protocol.HTTPSeedDomain{}}
	if receiver != nil {
		id := "unknown"
		if receiver.object != nil {
			id = receiver.object.id
		}
		seed.ReceiverID = &id
	}
	for _, frame := range m.frames {
		seen := &seedVisited{files: frame.function.pkg.Fset, functions: map[*httpFunction]bool{}, objects: map[*httpObject]bool{}}
		seed.Frames = append(seed.Frames, protocol.HTTPSeedFrame{Function: frame.function.name, Values: seedEnv(frame.env, seen)})
	}
	for _, v := range m.hit.arguments {
		id := ""
		if v.object != nil {
			id = v.object.id
		}
		seed.Arguments = append(seed.Arguments, protocol.HTTPSeedArgument{Kind: v.kind, SourceID: v.origin, ValueBase64: base64.StdEncoding.EncodeToString([]byte(v.text)), SuffixBase64: base64.StdEncoding.EncodeToString([]byte(v.suffix)), Identity: v.identity, ObjectID: id})
	}
	for source, d := range m.domains {
		var maximum *int
		if d.maximum != nil {
			v := int(*d.maximum)
			maximum = &v
		}
		seed.Domains = append(seed.Domains, protocol.HTTPSeedDomain{SourceID: source, MinBytes: int(d.minimum), MaxBytes: maximum, Constraints: append([]protocol.Evidence{}, d.evidence...)})
	}
	sort.Slice(seed.Domains, func(i, j int) bool { return seed.Domains[i].SourceID < seed.Domains[j].SourceID })
	return seed
}

// HTTPJointSeed independently replays the bounded interpreter in this same
// parsed session. A proof without a real admitted handler invocation is absent.
func HTTPJointSeed(ctx context.Context, session *program.Session, binding protocol.Binding) *protocol.HTTPExecutionSeed {
	m := analyzeHTTPPath(ctx, session, binding)
	if m.hit == nil || m.hit.scope != "admitted_request" || m.hit.seed == nil {
		return nil
	}
	return m.decorateSeed(m.hit.seed, binding)
}

func (m *httpPath) decorateSeed(seed *protocol.HTTPExecutionSeed, binding protocol.Binding) *protocol.HTTPExecutionSeed {
	seed.Operation = protocol.HTTPSeedOperation{Module: binding.Module, Package: binding.Package, Symbol: binding.Symbol}
	// A profile may name a type alias. The requested spelling is retained for
	// correlation, while sameness of declarations comes from go/types.
	fn := m.target.Origin()
	owner := m.packages[fn.Pkg().Path()]
	if owner == nil || owner.Module == nil {
		return nil
	}
	symbol := fn.Name()
	if receiver := fn.Signature().Recv(); receiver != nil {
		t := types.Unalias(receiver.Type())
		prefix := ""
		if pointer, ok := t.(*types.Pointer); ok {
			prefix = "*"
			t = types.Unalias(pointer.Elem())
		}
		named, ok := t.(*types.Named)
		if !ok {
			return nil
		}
		symbol = "(" + prefix + named.Obj().Name() + ")." + symbol
	}
	seed.Declaration = protocol.HTTPSeedOperation{Module: owner.Module.Path, Package: fn.Pkg().Path(), Symbol: symbol}
	return seed
}
