package main

import (
	"encoding/json"
	"io"
	"net/http"
)

type observation struct {
	First  []byte
	Second []byte
}

func Label(first, second []byte) []byte {
	out, _ := json.Marshal(observation{first, second})
	return out
}

type Pad struct{}

func (Pad) Stamp(first, second []byte) []byte {
	out, _ := json.Marshal(observation{first, second})
	return out
}

func forward(fn func([]byte, []byte) []byte, value []byte) (out []byte) {
	out = fn(value, []byte("fixed"))
	return
}
func newHandler() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		raw, err := io.ReadAll(r.Body)
		if err != nil {
			return
		}
		var operation func([]byte, []byte) []byte
		if usePad {
			p := Pad{}
			operation = p.Stamp
		} else {
			operation = Label
		}
		out := forward(operation, raw)
		_, _ = w.Write(out)
	})
}
func main() { _ = http.ListenAndServe("127.0.0.1:8080", newHandler()) }
