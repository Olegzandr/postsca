//go:build suffix

package main

func encode(s string) []byte { return []byte(s + "!") }
