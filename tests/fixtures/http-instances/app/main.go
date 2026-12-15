package main

import (
	"io"
	"net/http"
	"strings"

	api "example.org/http-joint-api"
)

func pass(fn func(string, string) string, first, second string) string {
	return fn(first, second)
}

func wrap(fn func(string, string) string) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		raw, err := io.ReadAll(r.Body)
		if err != nil { return }
		value := string(raw)
		if mode == "no_calls" || mode == "dead" { return }
		if mode == "unknown_continuation" {
			fn("ordinary", "")
			value = strings.TrimSpace(value)
			fn(value, "")
			return
		}
		if mode == "positive_unknown" {
			fn(value, "")
			value = strings.TrimSpace(value)
			fn(value, "")
			return
		}
		if mode == "wrapper" {
			pass(fn, "ordinary", "")
			pass(fn, value, "")
			return
		}
		if mode == "multiple" {
			fn("ordinary", "")
			fn("[]", "")
			fn(value, "")
			return
		}
		if mode == "incompatible" {
			fn(value, "ordinary")
			fn("ordinary", value)
			return
		}
		if mode == "two_objects" && usePad {
			one := &api.Pad{Name: "first"}
			two := &api.Pad{Name: "second"}
			one.Stamp("ordinary", "")
			two.Stamp(value, "")
			return
		}
		fn("ordinary", "")
		fn(value, "")
	})
}

func handler() http.Handler {
	if usePad {
		pad := &api.Pad{Name: "ordinary"}
		return wrap(pad.Stamp)
	}
	return wrap(api.Label)
}

// Neither declaring this function nor its target call creates a reachable case.
func dead() {
	if usePad {
		(&api.Pad{Name: "dead"}).Stamp("[]", "")
		return
	}
	api.Label("[]", "")
}

func main() {
	if mode == "local" {
		if usePad {
			pad := &api.Pad{Name: "local"}
			pad.Stamp("ordinary", "")
			pad.Stamp("[]", "")
			return
		}
		api.Label("ordinary", "")
		api.Label("[]", "")
		return
	}
	mux := http.NewServeMux()
	mux.Handle("/", handler())
	if mode == "routes" { mux.Handle("/second", handler()) }
	if mode == "unserved" { return }
	_ = http.ListenAndServe("127.0.0.1:8080", mux)
}
