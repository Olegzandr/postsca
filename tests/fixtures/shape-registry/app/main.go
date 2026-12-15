package main

import (
	"encoding/json"
	"io"
	"net/http"
	"os"
	"strings"
)

// These functions are ordinary synthetic APIs; no vulnerability is exercised.
type observation struct{ First, Second string }

func Label(first, second string) string {
	data, _ := json.Marshal(observation{first, second})
	return string(data)
}

type Pad struct{}

func (Pad) Stamp(first, second string) string { return Label(first, second) }
func ByteLabel(first, second []byte) string   { return Label(string(first), string(second)) }

type BytePad struct{}

func (BytePad) Stamp(first, second []byte) string {
	return Label(string(first), string(second))
}

func pass(fn func(string, string) string, value string) (out string) {
	out = fn(value, "independent")
	return
}

func unknownChoice() bool { return os.Getenv("SHAPE_CHOICE") == "yes" }

func wrap(fn func(string, string) string) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		raw, err := io.ReadAll(r.Body)
		if err != nil {
			return
		}
		value := string(raw)
		if mode == "literalvalid" {
			value = `["ordinary"]`
		} else if mode == "literalinvalid" {
			value = "independent"
		} else if mode == "suffix" {
			value = value + "!"
		} else if mode == "small" {
			if len(value) > 1 {
				return
			}
		} else if mode == "large" {
			if len(value) > 8 {
				return
			}
		} else if mode == "unknown" {
			value = strings.TrimSpace(value)
		} else if mode == "branch" {
			if unknownChoice() {
				value = "[]"
			} else {
				value = "independent"
			}
		}
		if mode == "byte" {
			if usePad {
				p := BytePad{}
				_, _ = w.Write([]byte(p.Stamp(raw, []byte("independent"))))
			} else {
				_, _ = w.Write([]byte(ByteLabel(raw, []byte("independent"))))
			}
			return
		}
		out := pass(fn, value)
		_, _ = w.Write([]byte(out))
	})
}

func newHandler() http.Handler {
	if usePad {
		p := Pad{}
		return wrap(p.Stamp)
	}
	return wrap(Label)
}

func main() {
	mux := http.NewServeMux()
	mux.Handle("/", newHandler())
	if mode != "unserved" {
		_ = http.ListenAndServe("127.0.0.1:8080", mux)
	}
}
