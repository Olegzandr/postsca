//go:build !suffix && !neighbor && !opaque

package main

import (
	"example.org/stage3-values/alpha"
	"example.org/stage3-values/beta"
	"example.org/stage3-values/input"
)

func main() {
	s := input.Read()
	beta.Store(s, "other")
	var transform = pass
	alpha.Accept(transform(s), "other")
}
