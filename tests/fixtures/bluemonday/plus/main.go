package main

import (
	"fmt"
	"log"
	"net/http"

	"github.com/microcosm-cc/bluemonday"
)

func newHandler() http.Handler {
	p := bluemonday.UGCPolicy()
	p.AllowElements("select", "option", "style")
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		clean := p.Sanitize(r.FormValue("body"))
		w.Header().Set("Content-Type", "text/html")
		fmt.Fprint(w, clean)
	})
}

func main() {
	log.Fatal(http.ListenAndServe("127.0.0.1:8080", newHandler()))
}
