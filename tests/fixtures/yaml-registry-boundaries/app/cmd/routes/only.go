//go:build !registered && !othermux && !registeredhandle && !globalmux && !ambiguous && !latercall

package main

import "net/http"

func main() { _ = http.HandlerFunc(Paint) }
