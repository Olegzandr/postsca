//go:build late

package main

import "example.org/demo-recorder"

func process(label string) {
	PrintCard(label)
	result := Printable(label)
	if !result {
		recorder.MarkRejected()
		return
	}
}
