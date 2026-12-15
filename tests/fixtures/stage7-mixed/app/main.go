package main

import (
	"os"

	"example.org/demo-recorder"
	"example.org/stage6-event-capture"
)

type Board struct{ log *capture.Recorder }

func Prime(b *Board, l *capture.Lane) { b.log.Mark(l, b) }
func Dry(b *Board, l *capture.Lane)   { b.log.Mark(l, b) }
func Brush(b *Board, l *capture.Lane) { b.log.Mark(l, b) }

func Printable(label string) bool {
	ok := label != "amber" && label != "violet"
	recorder.Observe("check", recorder.Object(), []string{label}, []bool{ok})
	return ok
}

func PrintCard(label string) {
	recorder.Observe("operation", recorder.Object(), []string{label}, nil)
}

func process(label string) {
	result := Printable(label)
	if !result {
		recorder.MarkRejected()
		return
	}
	PrintCard(label)
}

func Paper(label string) {}

func main() {
	Paper("plain")
	if len(os.Args) > 1 && os.Args[1] == "forward" {
		log := capture.New()
		left, right := &Board{log}, &Board{log}
		capture.Exercise(log, left, right, []any{Prime, Dry, Brush},
			func(b *Board, l *capture.Lane) { Prime(b, l) },
			func(b *Board, l *capture.Lane) { Dry(b, l) },
			func(b *Board, l *capture.Lane) { Brush(b, l) })
		return
	}
	recorder.Run(process)
}
