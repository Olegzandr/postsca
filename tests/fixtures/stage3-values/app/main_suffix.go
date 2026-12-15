//go:build suffix && !neighbor && !opaque

package main

import (
	"example.org/stage3-values/alpha"
	"example.org/stage3-values/beta"
	"example.org/stage3-values/input"
)

func main() {
	s := input.Read()
	alias := s
	wrapped := pass(alias + "!")
	alpha.Accept(wrapped, "other")
	beta.Store(wrapped, "other")
}
