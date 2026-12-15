package main

import "example.org/stage6-event-capture"

type Canvas struct{ log *capture.Recorder }

func Prime(c *Canvas, l *capture.Lane)  { c.log.Mark(l, c) }
func Dry(c *Canvas, l *capture.Lane)    { c.log.Mark(l, c) }
func Stroke(c *Canvas, l *capture.Lane) { c.log.Mark(l, c) }
func Sign(c *Canvas, l *capture.Lane)   { c.log.Mark(l, c) }

func main() {
	log := capture.New()
	left, right := &Canvas{log}, &Canvas{log}
	capture.Exercise(log, left, right, []any{Prime, Dry, Stroke, Sign},
		func(c *Canvas, l *capture.Lane) { Prime(c, l) },
		func(c *Canvas, l *capture.Lane) { Dry(c, l) },
		func(c *Canvas, l *capture.Lane) { Stroke(c, l) })
}
