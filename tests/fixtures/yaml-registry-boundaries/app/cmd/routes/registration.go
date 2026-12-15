//go:build registered

package main

import "net/http"

func main() {
	var board http.ServeMux
	board.HandleFunc("/paint", Paint)
}
