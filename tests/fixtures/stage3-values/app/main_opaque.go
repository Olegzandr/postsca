//go:build opaque && !neighbor && !suffix

package main

import (
	"example.org/stage3-values/alpha"
	"example.org/stage3-values/beta"
	"example.org/stage3-values/input"
)

func main() {
	s := input.Read()
	alias := s
	fn := pass
	wrapped := fn(alias)
	alpha.Accept(wrapped, "other")
	beta.Store(wrapped, "other")
}
