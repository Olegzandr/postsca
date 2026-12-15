//go:build opaque

package main

import "os"

func encode(s string) []byte { return []byte(os.Getenv(s)) }
