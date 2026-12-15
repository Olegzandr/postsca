//go:build !ignored && !inverted && !other && !changed && !late

package main

import "example.org/demo-recorder"

func process(label string) {
	result := Printable(label)
	if !result {
		recorder.MarkRejected()
		return
	}
	PrintCard(label)
}
