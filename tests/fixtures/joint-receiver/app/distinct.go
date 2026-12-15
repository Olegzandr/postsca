//go:build distinct

package main

import "example.org/joint-device"

func main() {
	p := &device.Device{}
	q := &device.Device{}
	p.Begin()
	q.Finish()
}
