package main

func Label(first, second []byte) {}

type Pad struct{}

func (Pad) Stamp(first, second []byte) {}

func main() {
	label := encode("ё")
	separator := []byte("!")
	Label(label, separator)
	Pad{}.Stamp(separator, label)
}
