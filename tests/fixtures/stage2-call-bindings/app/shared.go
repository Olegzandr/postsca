//go:build samecall

package main

import "github.com/asaskevich/govalidator"

func main() {
	govalidator.Contains("match this string", "this")
}
