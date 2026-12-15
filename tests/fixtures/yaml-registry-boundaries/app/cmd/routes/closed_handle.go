//go:build registeredhandle

package main

import "net/http"

func main() {
	var board http.ServeMux
	board.Handle("/paint", http.HandlerFunc(Paint))
}
