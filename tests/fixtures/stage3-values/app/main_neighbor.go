//go:build neighbor && !suffix && !opaque

package main

import (
	"example.org/stage3-values/alpha"
	"example.org/stage3-values/beta"
	"example.org/stage3-values/input"
)

func main() {
	s := input.Read()
	alias := s
	wrapped := pass(alias)
	alpha.Accept("other", wrapped)
	beta.Store("other", wrapped)
}
