//go:build !distinct && !branches && !field && !unknown

package main

import "example.org/joint-device"

func main() {
	p := &device.Device{}
	q := p
	p.Begin()
	q.Finish()
}
