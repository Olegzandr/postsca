//go:build ambiguous

package main

import (
	"net/http"
	"os"
)

func selectHandler() http.HandlerFunc {
	if len(os.Args) > 1 {
		return Paint
	}
	return func(http.ResponseWriter, *http.Request) {}
}

func main() {
	var board http.ServeMux
	board.HandleFunc("/paint", selectHandler())
}
