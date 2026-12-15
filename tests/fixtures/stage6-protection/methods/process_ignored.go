//go:build ignored

package main

func (board *Board) apply(label string) {
	result := board.Reserved(label, "label")
	_ = result
	board.Keep("label", label)
}
