//go:build othermux

package main

import "net/http"

func main() {
	var registered, served http.ServeMux
	registered.HandleFunc("/paint", Paint)
	_ = http.ListenAndServe("127.0.0.1:0", &served)
}
