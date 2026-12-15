//go:build latercall

package main

import "net/http"

func main() {
	var board http.ServeMux
	board.HandleFunc("/paint", Paint)
	Mark()
}
