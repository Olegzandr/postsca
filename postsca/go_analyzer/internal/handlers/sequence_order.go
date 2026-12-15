package handlers

import (
	"fmt"
	"slices"
	"strconv"

	"example.org/postsca-go-analyzer/internal/program"
	"example.org/postsca-go-analyzer/internal/protocol"
)

// Edges carry their original indices so every transitive order proof can
// identify the records used. BFS trees are cached only for this one query.
type recordedEdge struct{ to, index int }
type eventGraph struct {
	doc             *program.TraceDocument
	events, objects map[string]int
	next            [][]recordedEdge
	trees           map[int]map[int]int
}

const maxSequenceEvents = 256
const maxSequencePairs = 256

func buildEventGraph(doc *program.TraceDocument) (*eventGraph, error) {
	if len(doc.Events) > maxSequenceEvents || len(doc.Order) > 4096 {
		return nil, fmt.Errorf("order analysis supports up to %d events and 4096 declared edges per run", maxSequenceEvents)
	}
	g := &eventGraph{doc: doc, events: map[string]int{}, objects: map[string]int{},
		next: make([][]recordedEdge, len(doc.Events)), trees: map[int]map[int]int{}}
	for i, obj := range doc.Objects {
		if _, exists := g.objects[obj.ID]; exists {
			return nil, fmt.Errorf("duplicate object instance %q", obj.ID)
		}
		g.objects[obj.ID] = i
	}
	for i, e := range doc.Events {
		if _, exists := g.events[e.ID]; exists {
			return nil, fmt.Errorf("duplicate event instance %q", e.ID)
		}
		if !slices.Contains(doc.Streams, e.Stream) {
			return nil, fmt.Errorf("unknown stream %q", e.Stream)
		}
		for _, o := range e.Objects {
			if _, ok := g.objects[o]; !ok {
				return nil, fmt.Errorf("unknown object %q in event %q", o, e.ID)
			}
		}
		g.events[e.ID] = i
	}
	// Validate the complete order before relying even on a single edge.
	counts := make([]int, len(g.next))
	for ix, edge := range doc.Order {
		a, ok1 := g.events[edge.Before]
		b, ok2 := g.events[edge.After]
		if !ok1 || !ok2 {
			return nil, fmt.Errorf("unresolved event in /order/%d", ix)
		}
		g.next[a] = append(g.next[a], recordedEdge{b, ix})
		counts[b]++
	}
	var pending []int
	for i, n := range counts {
		if n == 0 {
			pending = append(pending, i)
		}
	}
	for i := 0; i < len(pending); i++ {
		for _, edge := range g.next[pending[i]] {
			counts[edge.to]--
			if counts[edge.to] == 0 {
				pending = append(pending, edge.to)
			}
		}
	}
	if len(pending) != len(g.next) {
		return nil, fmt.Errorf("cyclic order in the recorded run")
	}
	return g, nil
}

type traceRefs map[string]bool

func (r traceRefs) add(collection string, index int) {
	r["/"+collection+"/"+strconv.Itoa(index)] = true
}

func (r traceRefs) list() []string {
	out := make([]string, 0, len(r))
	for p := range r {
		out = append(out, p)
	}
	slices.Sort(out)
	return out
}

// precedes is strict. When requested, add the edges of one witness path.
func (g *eventGraph) precedes(a, b int, proof traceRefs) bool {
	if a == b {
		return false
	}
	prev, exists := g.trees[a]
	if !exists {
		prev = make(map[int]int)
		q := []int{a}
		for i := 0; i < len(q); i++ {
			for _, e := range g.next[q[i]] {
				if _, seen := prev[e.to]; !seen {
					prev[e.to] = e.index
					q = append(q, e.to)
				}
			}
		}
		g.trees[a] = prev
	}
	if _, ok := prev[b]; !ok {
		return false
	}
	if proof != nil {
		for cur := b; cur != a; {
			ix := prev[cur]
			proof.add("order", ix)
			cur = g.events[g.doc.Order[ix].Before]
		}
	}
	return true
}

func (g *eventGraph) intervalCovered(a, b int, kinds map[string]bool, refs traceRefs) bool {
	stream := g.doc.Events[a].Stream
	covered := map[string]bool{}
	for i, scope := range g.doc.Coverage {
		if scope.Stream != stream || scope.Completeness != "complete" {
			continue
		}
		needed := false
		for _, k := range scope.EventKinds {
			if kinds[k] && !covered[k] {
				needed = true
			}
		}
		if !needed {
			continue
		}
		switch scope.Window.Kind {
		case "inclusive_events":
			first, ok1 := g.events[scope.Window.First]
			last, ok2 := g.events[scope.Window.Last]
			if !ok1 || !ok2 || g.doc.Events[first].Stream != stream || g.doc.Events[last].Stream != stream ||
				(first != a && !g.precedes(first, a, nil)) || (last != b && !g.precedes(b, last, nil)) {
				continue
			}
			g.precedes(first, a, refs)
			g.precedes(b, last, refs)
		case "whole_run":
		default:
			continue
		}
		refs.add("coverage", i)
		for _, k := range scope.EventKinds {
			if kinds[k] {
				covered[k] = true
			}
		}
	}
	return len(covered) == len(kinds)
}

func (g *eventGraph) evaluatePair(a, b int, immediate bool, kinds map[string]bool) protocol.SequencePair {
	left, right := g.doc.Events[a], g.doc.Events[b]
	pair := protocol.SequencePair{First: left.ID, Second: right.ID, FirstStream: left.Stream, SecondStream: right.Stream,
		FirstObjects: left.Objects, SecondObjects: right.Objects}
	refs := traceRefs{}
	refs.add("events", a)
	refs.add("events", b)
	for _, event := range []program.TraceEvent{left, right} {
		for _, object := range event.Objects {
			refs.add("objects", g.objects[object])
		}
	}
	finish := func(status, reason string) protocol.SequencePair {
		pair.Status, pair.Reason, pair.SourcePointers = status, reason, refs.list()
		return pair
	}
	if left.Stream != right.Stream {
		return finish("UNKNOWN", "The instances belong to different streams")
	}
	if len(left.Objects) != 1 || len(right.Objects) != 1 || left.Objects[0] != right.Objects[0] {
		return finish("UNKNOWN", "The two instances do not establish one shared object")
	}
	if g.precedes(b, a, refs) {
		return finish("FALSE", "The recorded order connects the second instance to the first")
	}
	if !g.precedes(a, b, refs) {
		return finish("UNKNOWN", "No happens-before path orders the two observed instances")
	}
	if !immediate {
		return finish("TRUE", "Recorded happens-before edges connect these instances on one object")
	}
	possibleMiddle := false
	for i, e := range g.doc.Events {
		if i == a || i == b || e.Stream != left.Stream || !kinds[e.Kind] {
			continue
		}
		refs.add("events", i)
		if g.precedes(a, i, nil) && g.precedes(i, b, nil) {
			g.precedes(a, i, refs)
			g.precedes(i, b, refs)
			return finish("FALSE", fmt.Sprintf("Selected intermediate event %q is strictly between the endpoints", e.ID))
		}
		if !g.precedes(i, a, refs) && !g.precedes(b, i, refs) {
			possibleMiddle = true
		}
	}
	if possibleMiddle {
		return finish("UNKNOWN", "The partial order does not place every selected intermediate outside the interval")
	}
	if !g.intervalCovered(a, b, kinds, refs) {
		return finish("UNKNOWN", "Complete observation of this interval and every counted event kind is unavailable")
	}
	return finish("TRUE", "Ordered endpoints enclose no counted event in the completely observed interval")
}
