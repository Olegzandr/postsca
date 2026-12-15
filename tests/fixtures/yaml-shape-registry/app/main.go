package main

import (
    "io"
    "net/http"
    "strings"
    yaml "gopkg.in/yaml.v2"
)

func pass(fn func([]byte, interface{}) error, value []byte) error {
    var decoded interface{}
    return fn(value, &decoded)
}

func wrap(fn func([]byte, interface{}) error) http.Handler {
    return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
        raw, err := io.ReadAll(r.Body)
        if err != nil { return }
        value := string(raw)
        if mode == "literal" { value = "ordinary: value\n" }
        if mode == "large" { if len(value) > 1020153 { return } }
        if mode == "below" { if len(value) > 1020152 { return } }
        if mode == "tiny" { if len(value) > 1 { return } }
        if mode == "suffix" { value = value + "!" }
        if mode == "newline" { value = value + "\n" }
        if mode == "unknown" { value = strings.TrimSpace(value) }
        _ = pass(fn, []byte(value))
        w.WriteHeader(http.StatusNoContent)
    })
}

func handler() http.Handler { return wrap(yaml.Unmarshal) }
func main() {
    mux := http.NewServeMux()
    mux.Handle("/", handler())
    _ = http.ListenAndServe("127.0.0.1:8080", mux)
}
