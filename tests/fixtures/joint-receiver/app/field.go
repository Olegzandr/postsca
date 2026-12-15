//go:build field

package main

import "example.org/joint-device"

func main() {
	p := &device.Device{}
	p.Enabled = true
	if p.Enabled {
		p.Begin()
	}
	p.Enabled = false
	if p.Enabled {
		p.Finish()
	}
}
