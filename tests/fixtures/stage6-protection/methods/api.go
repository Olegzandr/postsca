package main

import "example.org/demo-recorder"

type Board struct{ ID string }

var board = &Board{ID: "demo-board"}

func (b *Board) Reserved(label, column string) bool {
	reserved := column == "label" && (label == "amber" || label == "violet")
	recorder.Observe("check", b.ID, []string{label, column}, []bool{reserved})
	return reserved
}

func (b *Board) Keep(column, label string) {
	recorder.Observe("operation", b.ID, []string{column, label}, nil)
}

func main() { recorder.Run(board.apply) }
