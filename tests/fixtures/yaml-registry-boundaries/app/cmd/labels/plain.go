//go:build !suffix && !limited && !opaque

package main

func encode(s string) []byte { return []byte(s) }
