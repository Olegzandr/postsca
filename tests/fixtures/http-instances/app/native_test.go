package main

import (
	"net/http/httptest"
	"strings"
	"testing"

	api "example.org/http-joint-api"
)

func TestNativeFiniteControl(t *testing.T) {
	var values [][2]string
	fn := func(first, second string) string {
		values = append(values, [2]string{first, second})
		if usePad { return (&api.Pad{Name: "native"}).Stamp(first, second) }
		return api.Label(first, second)
	}
	request := httptest.NewRequest("POST", "http://control.test/", strings.NewReader("[\"native\"]"))
	wrap(fn).ServeHTTP(httptest.NewRecorder(), request)
	want := map[string]int{"first_negative": 2, "multiple": 3, "wrapper": 2,
		"incompatible": 2, "no_calls": 0, "unknown_continuation": 2,
		"positive_unknown": 2, "dead": 0, "unserved": 2, "two_objects": 2,
		"routes": 2, "local": 2}[mode]
	if mode == "two_objects" && usePad { want = 0 }
	if len(values) != want { t.Fatalf("%s: got %v, want %d calls", mode, values, want) }
	t.Logf("mode=%s function_recorder_values=%q; this run observes only the supplied ordinary bytes", mode, values)
}
