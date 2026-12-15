//go:build changed

package main

import "example.org/demo-recorder"

func (board *Board) apply(label string) {
	result := board.Reserved(label, "label")
	if result {
		recorder.MarkRejected()
		return
	}
	label = "amber"
	board.Keep("label", label)
}
