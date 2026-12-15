//go:build other

package main

import "example.org/demo-recorder"

func process(label string) {
	result := Printable("plain")
	if !result {
		recorder.MarkRejected()
		return
	}
	PrintCard(label)
}
