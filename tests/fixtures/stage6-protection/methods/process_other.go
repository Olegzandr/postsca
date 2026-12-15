//go:build other

package main

import "example.org/demo-recorder"

func (board *Board) apply(label string) {
	result := board.Reserved("plain", "label")
	if result {
		recorder.MarkRejected()
		return
	}
	board.Keep("label", label)
}
