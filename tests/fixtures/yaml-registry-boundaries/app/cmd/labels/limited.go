//go:build limited

package main

func encode(s string) []byte {
	if len(s) > 1 {
		return []byte("?")
	}
	return []byte(s)
}
