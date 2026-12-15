// Package capture records only this fixture's explicitly instrumented operations.
package capture

import (
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"os"
	"reflect"
	"runtime"
	"runtime/debug"
	"slices"
	"strings"
	"sync"
)

type event struct {
	ID      string   `json:"id"`
	Kind    string   `json:"kind"`
	Stream  string   `json:"stream"`
	Objects []string `json:"objects"`
}

type edge struct {
	Before string `json:"before"`
	After  string `json:"after"`
}

type object struct {
	ID   string `json:"id"`
	Type string `json:"type"`
}

type scope struct {
	Stream       string            `json:"stream"`
	Kinds        []string          `json:"event_kinds"`
	Completeness string            `json:"completeness"`
	Window       map[string]string `json:"window"`
}

type record struct {
	Target   string   `json:"target_id"`
	Build    string   `json:"build_id"`
	Run      string   `json:"run_id"`
	Streams  []string `json:"streams"`
	Objects  []object `json:"objects"`
	Events   []event  `json:"events"`
	Order    []edge   `json:"order"`
	Coverage []scope  `json:"coverage"`
}

// Each Lane is owned by exactly one goroutine. Its stream identifies the
// application process or channel whose events the operator is comparing.
type Lane struct {
	stream   string
	id       string
	count    int
	previous string
}

type Recorder struct {
	mu  sync.Mutex
	log record
	ids map[any]string
}

func New() *Recorder {
	if len(os.Args) != 3 {
		panic("require mode and run identifier")
	}
	info, ok := debug.ReadBuildInfo()
	if !ok || info.Path == "" {
		panic("missing executable package identity")
	}
	path, err := os.Executable()
	if err != nil {
		panic(err)
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		panic(err)
	}
	return &Recorder{ids: make(map[any]string), log: record{
		Target: info.Path, Build: fmt.Sprintf("sha256:%x", sha256.Sum256(raw)), Run: os.Args[2],
		Events: []event{}, Order: []edge{}, Streams: []string{"primary"},
	}}
}

func (r *Recorder) kind(pc uintptr) string {
	name := runtime.FuncForPC(pc).Name()
	symbol, ok := strings.CutPrefix(name, "main.")
	if !ok {
		panic("a fixture event must be declared in the selected main package")
	}
	return "go:" + r.log.Target + "#" + symbol
}

// Mark runs inside the event API itself. The mutex makes the journal
// race-free. Only per-lane program order becomes an edge in the trace.
func (r *Recorder) Mark(lane *Lane, obj any) {
	pc, _, _, ok := runtime.Caller(1)
	if !ok {
		panic("missing caller")
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	identity, ok := r.ids[obj]
	if !ok {
		panic("unregistered event receiver")
	}
	lane.count++
	id := fmt.Sprintf("%s-%d", lane.id, lane.count)
	r.log.Events = append(r.log.Events, event{id, r.kind(pc), lane.stream, []string{identity}})
	if lane.previous != "" {
		r.log.Order = append(r.log.Order, edge{lane.previous, id})
	}
	lane.previous = id
}

// Exercise dispatches a closed family of native test runs. Every operation
// in declared has its own Mark call. No background emitter survives the join.
func Exercise[T comparable](r *Recorder, left, right T, declared []any, first, last, extra func(T, *Lane)) {
	for i, obj := range []T{left, right} {
		id := fmt.Sprintf("object-%d", i+1)
		r.ids[obj] = id
		r.log.Objects = append(r.log.Objects, object{id, reflect.TypeOf(obj).String()})
	}
	kinds := make([]string, len(declared))
	for i, fn := range declared {
		kinds[i] = r.kind(reflect.ValueOf(fn).Pointer())
	}
	mainLane := &Lane{stream: "primary", id: "main"}
	mode := os.Args[1]
	window := map[string]string{"kind": "whole_run"}
	completeness := "complete"
	switch mode {
	case "forward", "partial", "interval":
		first(left, mainLane)
		last(left, mainLane)
		if mode == "partial" {
			completeness = "partial"
		}
		if mode == "interval" {
			window = map[string]string{"kind": "inclusive_events", "first": "main-1", "last": "main-2"}
		}
	case "outside-interval":
		extra(left, mainLane)
		first(left, mainLane)
		last(left, mainLane)
		window = map[string]string{"kind": "inclusive_events", "first": "main-1", "last": "main-2"}
	case "reverse":
		last(left, mainLane)
		first(left, mainLane)
	case "intermediate":
		first(left, mainLane)
		extra(left, mainLane)
		last(left, mainLane)
	case "different-objects":
		first(left, mainLane)
		last(right, mainLane)
	case "different-streams":
		first(left, mainLane)
		mainLane.stream = "secondary"
		r.log.Streams = append(r.log.Streams, mainLane.stream)
		last(left, mainLane)
	case "unordered":
		other := &Lane{stream: "primary", id: "worker"}
		var wg sync.WaitGroup
		wg.Add(2)
		go func() { defer wg.Done(); first(left, mainLane) }()
		go func() { defer wg.Done(); last(left, other) }()
		wg.Wait()
	case "first-only":
		first(left, mainLane)
	case "last-only":
		last(left, mainLane)
	case "repeat":
		first(left, mainLane)
		last(left, mainLane)
		first(left, mainLane)
		last(left, mainLane)
	default:
		panic("unknown control")
	}
	for _, stream := range r.log.Streams {
		r.log.Coverage = append(r.log.Coverage, scope{stream, kinds, completeness, window})
	}
	// A consumer that infers order from array offsets will fail these controls.
	slices.Reverse(r.log.Events)
	if err := json.NewEncoder(os.Stdout).Encode(r.log); err != nil {
		panic(err)
	}
}
