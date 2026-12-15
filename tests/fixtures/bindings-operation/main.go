package main

import target "example.org/bindings-control/lib"

func Called() {}

func main() {
	target.Called()
	var reader target.Reader
	reader.Read()
}
