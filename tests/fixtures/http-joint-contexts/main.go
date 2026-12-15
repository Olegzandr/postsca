package main

import (
	"io"
	"net/http"
)

type Pad struct{}

func First(left, right string)         {}
func Second(left, right string)        {}
func (*Pad) First(left, right string)  {}
func (*Pad) Second(left, right string) {}

// All four targets use this physical call expression. The supplied function
// and, for a bound method, its receiver remain part of each invocation context.
func bridge(target func(string, string), body string) {
	target(body, "[]")
}

func main() {
	p, q := &Pad{}, &Pad{}
	mux := http.NewServeMux()
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		bridge(First, string(body))
		bridge(Second, string(body))
		bridge(p.First, string(body))
		bridge(q.Second, string(body))
	})
	http.ListenAndServe(":8080", mux)
}
