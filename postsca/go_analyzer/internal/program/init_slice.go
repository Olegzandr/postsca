package program

import (
	"go/token"
	"go/types"

	"golang.org/x/tools/go/callgraph/rta"
	"golang.org/x/tools/go/ssa"
	"golang.org/x/tools/go/ssa/ssautil"
	"golang.org/x/tools/go/types/typeutil"
)

type initSliceWrites map[string]*typeutil.Map

func (w initSliceWrites) mark(field *types.Var) {
	if field.Exported() {
		return
	}
	if _, ok := field.Type().Underlying().(*types.Slice); !ok {
		return
	}
	if w[field.Id()] == nil {
		w[field.Id()] = new(typeutil.Map)
	}
	w[field.Id()].Set(field.Type(), true)
}

// For a fresh struct already proved to exist on entry to main, a private
// slice starts nil if no initializer can populate its header. Look for writes
// even in callees, goroutines and callbacks. An escaping field address or a
// whole-struct store also invalidates the proof. Key private names by package
// so conversions between compatible struct types cannot hide the field.
func (s *Session) UntouchedInitSlice(field *types.Var) bool {
	if field.Exported() || field.Pkg() == nil || len(s.initial) != 1 || s.initial[0].Name != "main" {
		return false
	}
	s.initWritesOnce.Do(func() { s.initSliceWrites = s.collectInitSliceWrites() })
	if s.initSliceWrites == nil {
		return false
	}
	t := s.initSliceWrites[field.Id()]
	return t == nil || t.At(field.Type()) == nil
}

func (s *Session) collectInitSliceWrites() (writes initSliceWrites) {
	// A build unsupported by the SSA backend supplies no initial values.
	defer func() {
		if recover() != nil {
			writes = nil
		}
	}()
	prog, roots := ssautil.AllPackages(s.initial, ssa.InstantiateGenerics)
	prog.Build()
	entry := roots[0].Func("init")
	if entry == nil {
		return nil
	}
	writes = initSliceWrites{}
	s.initFlagWrites = map[string]token.Pos{}
	recordFlag := func(field *types.Var, pos token.Pos) {
		if field.Exported() || types.TypeString(field.Type(), func(p *types.Package) string { return p.Path() }) != "*flag.FlagSet" {
			return
		}
		if previous, ok := s.initFlagWrites[field.Id()]; ok && previous != pos {
			pos = token.NoPos
		}
		s.initFlagWrites[field.Id()] = pos
	}
	for fn := range rta.Analyze([]*ssa.Function{entry}, false).Reachable {
		for _, block := range fn.Blocks {
			for _, instr := range block.Instrs {
				switch x := instr.(type) {
				case *ssa.FieldAddr:
					ptr, ok := x.X.Type().Underlying().(*types.Pointer)
					if !ok {
						continue
					}
					st, ok := ptr.Elem().Underlying().(*types.Struct)
					if !ok {
						continue
					}
					field := st.Field(x.Field)
					for _, use := range *x.Referrers() {
						if load, ok := use.(*ssa.UnOp); !ok || load.Op != token.MUL {
							writes.mark(field)
							pos := token.NoPos
							if store, ok := use.(*ssa.Store); ok && store.Addr == x {
								pos = x.Pos()
							}
							recordFlag(field, pos)
						}
					}
				case *ssa.Store:
					if st, ok := x.Val.Type().Underlying().(*types.Struct); ok {
						for field := range st.Fields() {
							writes.mark(field)
							recordFlag(field, token.NoPos)
						}
					}
				}
			}
		}
	}
	return writes
}

// Only retain a constructor's flag-set alias when its literal field is the
// sole possible initialization-time store; an escaping address is opaque.
func (s *Session) InitFlagFieldAt(field *types.Var, pos token.Pos) bool {
	if field.Exported() || !pos.IsValid() || len(s.initial) != 1 || s.initial[0].Name != "main" {
		return false
	}
	s.initWritesOnce.Do(func() { s.initSliceWrites = s.collectInitSliceWrites() })
	return s.initSliceWrites != nil && s.initFlagWrites[field.Id()] == pos
}
