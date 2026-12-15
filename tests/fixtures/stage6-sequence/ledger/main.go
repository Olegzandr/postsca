package main

import "example.org/stage6-event-capture"

type Book struct{ log *capture.Recorder }

func (b *Book) Open(l *capture.Lane)  { b.log.Mark(l, b) }
func (b *Book) Close(l *capture.Lane) { b.log.Mark(l, b) }
func (b *Book) Note(l *capture.Lane)  { b.log.Mark(l, b) }
func (b *Book) Stamp(l *capture.Lane) { b.log.Mark(l, b) }

func main() {
	log := capture.New()
	left, right := &Book{log}, &Book{log}
	capture.Exercise(log, left, right, []any{(*Book).Open, (*Book).Close, (*Book).Note, (*Book).Stamp},
		func(b *Book, l *capture.Lane) { b.Open(l) },
		func(b *Book, l *capture.Lane) { b.Close(l) },
		func(b *Book, l *capture.Lane) { b.Note(l) })
}
