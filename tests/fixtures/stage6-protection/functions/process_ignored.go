//go:build ignored

package main

func process(label string) {
	result := Printable(label)
	_ = result
	PrintCard(label)
}
