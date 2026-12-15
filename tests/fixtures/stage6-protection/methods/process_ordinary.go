//go:build !ignored && !inverted && !other && !changed && !late

package main

import "example.org/demo-recorder"

func (board *Board) apply(label string) {
	result := board.Reserved(label, "label")
	if result {
		recorder.MarkRejected()
		return
	}
	board.Keep("label", label)
}
