// This local recorder emits the concrete events in one prescribed batch of label tests.
package recorder

import (
	"encoding/json"
	"os"
	"runtime"
	"strconv"
	"strings"
)

type event struct {
	Step      int      `json:"step"`
	Kind      string   `json:"kind"`
	File      string   `json:"file"`
	Line      int      `json:"line"`
	Symbol    string   `json:"symbol"`
	Object    string   `json:"object_id"`
	Arguments []string `json:"arguments"`
	Results   []bool   `json:"results"`
}
type trial struct {
	Scope     string  `json:"scope_id"`
	Run       string  `json:"run_id"`
	Instance  string  `json:"instance_id"`
	Object    string  `json:"object_id"`
	Input     string  `json:"input"`
	Completed bool    `json:"completed"`
	Count     int     `json:"event_count"`
	Events    []event `json:"events"`
}

var active trial

func Observe(kind, object string, args []string, results []bool) {
	pc, _, _, _ := runtime.Caller(1)
	_, file, line, _ := runtime.Caller(2)
	name := strings.TrimPrefix(runtime.FuncForPC(pc).Name(), "main.")
	active.Events = append(active.Events, event{len(active.Events) + 1, kind, file, line, name, object, args, results})
}
func MarkRejected()  { Observe("reject", active.Object, nil, nil) }
func Object() string { return active.Object }
func Run(process func(string)) {
	if len(os.Args) < 4 {
		panic("scope, run and label(s) required")
	}
	for i, label := range os.Args[3:] {
		active = trial{Scope: os.Args[1], Run: os.Args[2], Instance: "row-" + strconv.Itoa(i), Object: "demo-board", Input: label, Events: []event{}}
		process(label)
		active.Count = len(active.Events)
		active.Completed = true
		if err := json.NewEncoder(os.Stdout).Encode(active); err != nil {
			panic(err)
		}
	}
}
