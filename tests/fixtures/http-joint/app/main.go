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
		second := string(raw)
		if mode == "exhausted" {
			tail, readErr := io.ReadAll(r.Body)
			if readErr != nil { return }
			second = string(tail)
		}
		if mode == "branch" {
			if r.Method == http.MethodPost {
				value = "[]"
			} else {
				value = "ordinary"
			}
		}
		if mode == "unknown" { value = strings.TrimSpace(value) }
		if mode == "limited" { if len(value) > 8 { return } }
		if mode == "tiny" { if len(value) > 1 { return } }
		if mode == "suffix" { value += "!" }
		if mode == "literal" { value = "ordinary" }
		out := pass(fn, value, second)
		_, _ = w.Write([]byte(out))
	})
}

func handler() http.Handler {
	if usePad {
		pad := &api.Pad{Name: "ordinary"}
		return wrap(pad.Stamp)
	}
	return wrap(api.Label)
}

func main() {
	mux := http.NewServeMux()
	mux.Handle("/", handler())
	_ = http.ListenAndServe("127.0.0.1:8080", mux)
}
