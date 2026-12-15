//go:build inverted

package main

import "example.org/demo-recorder"

func process(label string) {
	result := Printable(label)
	if result {
		recorder.MarkRejected()
		return
	}
	PrintCard(label)
}
