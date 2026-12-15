package main

import (
	"log"
	"net/http"
	"os"

	"sigs.k8s.io/yaml"
)

func newHandler() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		path := os.Getenv("YAML_INPUT_PATH")
		raw, err := os.ReadFile(path)
		if err != nil {
			http.Error(w, "cannot read configured file", http.StatusInternalServerError)
			return
		}
		result, err := yaml.YAMLToJSON(raw)
		if err != nil {
			http.Error(w, "invalid YAML", http.StatusBadRequest)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write(result)
	})
}

func main() {
	log.Fatal(http.ListenAndServe("127.0.0.1:8080", newHandler()))
}
