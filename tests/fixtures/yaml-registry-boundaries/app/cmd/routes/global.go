//go:build globalmux

package main

import "net/http"

func main() {
	http.HandleFunc("/paint", Paint)
}
