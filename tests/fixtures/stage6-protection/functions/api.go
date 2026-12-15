package main

import "example.org/demo-recorder"

func Printable(label string) bool {
	ok := label != "amber" && label != "violet"
	recorder.Observe("check", recorder.Object(), []string{label}, []bool{ok})
	return ok
}

func PrintCard(label string) {
	recorder.Observe("operation", recorder.Object(), []string{label}, nil)
}

func main() { recorder.Run(process) }
