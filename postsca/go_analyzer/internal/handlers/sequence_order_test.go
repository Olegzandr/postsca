package handlers

import (
	"slices"
	"testing"

	"example.org/postsca-go-analyzer/internal/program"
)

func recordedOrder() *program.TraceDocument {
	// Deliberately store finish first. There is no implicit order between
	// records, even when they come from the same stream.
	return &program.TraceDocument{Streams: []string{"one", "two"},
		Objects: []program.TraceObject{{ID: "book", Type: "Book"}, {ID: "other", Type: "Book"}},
		Events: []program.TraceEvent{
			{ID: "finish", Kind: "B", Stream: "one", Objects: []string{"book"}},
			{ID: "start", Kind: "A", Stream: "one", Objects: []string{"book"}},
			{ID: "note", Kind: "M", Stream: "one", Objects: []string{"book"}}},
		Order: []program.TraceOrder{{Before: "start", After: "note"}, {Before: "note", After: "finish"}}}
}

func TestSequenceProvesOrderForConcreteInstances(t *testing.T) {
	cases := []struct {
		label, status   string
		change          func(*program.TraceDocument)
		requiredPointer string
	}{
		{"transitive", "TRUE", nil, "/order/1"},
		{"incomparable", "UNKNOWN", func(d *program.TraceDocument) { d.Order = nil }, "/events/0"},
		{"reverse", "FALSE", func(d *program.TraceDocument) { d.Order = []program.TraceOrder{{Before: "finish", After: "start"}} }, "/order/0"},
		{"different-object", "UNKNOWN", func(d *program.TraceDocument) { d.Events[0].Objects = []string{"other"} }, "/objects/1"},
		{"ambiguous-object", "UNKNOWN", func(d *program.TraceDocument) { d.Events[0].Objects = []string{"book", "other"} }, "/objects/1"},
		{"different-stream", "UNKNOWN", func(d *program.TraceDocument) { d.Events[0].Stream = "two" }, "/events/1"},
	}
	for _, tc := range cases {
		t.Run(tc.label, func(t *testing.T) {
			d := recordedOrder()
			if tc.change != nil {
				tc.change(d)
			}
			g, err := buildEventGraph(d)
			if err != nil {
				t.Fatal(err)
			}
			r := g.evaluatePair(1, 0, false, nil)
			if r.Status != tc.status || !slices.Contains(r.SourcePointers, tc.requiredPointer) {
				t.Fatalf("unexpected pair: %+v", r)
			}
		})
	}
}

func TestSequenceRequiresCoverageForEachCountedKindAndTheInterval(t *testing.T) {
	cases := []struct {
		label, status string
		kinds         []string
		complete      bool
		first, last   string
		unordered     bool
	}{
		{"observed-middle-in-partial", "FALSE", []string{"M"}, false, "", "", false},
		{"selected-does-not-count-M", "TRUE", []string{"Other"}, true, "start", "finish", false},
		{"missing-kind", "UNKNOWN", []string{"Other", "Undeclared"}, true, "start", "finish", false},
		{"window-too-short", "UNKNOWN", []string{"Other"}, true, "note", "finish", false},
		{"incomplete", "UNKNOWN", []string{"Other"}, false, "start", "finish", false},
		{"unplaced-middle", "UNKNOWN", []string{"M"}, true, "start", "finish", true},
	}
	for _, tc := range cases {
		t.Run(tc.label, func(t *testing.T) {
			d := recordedOrder()
			scope := program.CoverageScope{Stream: "one", EventKinds: []string{"M", "Other"}, Completeness: "partial"}
			if tc.complete {
				scope.Completeness = "complete"
			}
			scope.Window.Kind = "whole_run"
			if tc.first != "" {
				scope.Window.Kind = "inclusive_events"
				scope.Window.First = tc.first
				scope.Window.Last = tc.last
			}
			d.Coverage = []program.CoverageScope{scope}
			if tc.unordered {
				d.Order = []program.TraceOrder{{Before: "start", After: "finish"}}
			}
			g, err := buildEventGraph(d)
			if err != nil {
				t.Fatal(err)
			}
			kinds := map[string]bool{}
			for _, k := range tc.kinds {
				kinds[k] = true
			}
			r := g.evaluatePair(1, 0, true, kinds)
			if r.Status != tc.status || r.Reason == "" || (r.Status == "TRUE" && !slices.Contains(r.SourcePointers, "/coverage/0")) {
				t.Fatalf("unexpected interval result: %+v", r)
			}
		})
	}
}

func TestSequenceRejectsCyclicAndUnboundOrders(t *testing.T) {
	for _, edge := range []program.TraceOrder{{Before: "finish", After: "start"}, {Before: "unknown", After: "start"}} {
		d := recordedOrder()
		d.Order = append(d.Order, edge)
		if _, err := buildEventGraph(d); err == nil {
			t.Fatalf("accepted %+v", edge)
		}
	}
}
