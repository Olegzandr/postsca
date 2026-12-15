package main

import (
	"io"
	"net/http"
)

func Label(first, second []byte) []byte { return first }

func paint(w http.ResponseWriter, r *http.Request) {
	body, err := io.ReadAll(r.Body)
	if err != nil {
		return
	}
	_, _ = w.Write(Label(body, []byte("fixed")))
}

// A function-shaped Handler need not invoke its underlying function.
type Drop func(http.ResponseWriter, *http.Request)

func (Drop) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	w.WriteHeader(http.StatusNoContent)
}

func main() { _ = http.ListenAndServe(":8080", Drop(paint)) }
