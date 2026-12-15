//go:build late

package main

import "example.org/demo-recorder"

func (board *Board) apply(label string) {
	board.Keep("label", label)
	result := board.Reserved(label, "label")
	if result {
		recorder.MarkRejected()
		return
	}
}
