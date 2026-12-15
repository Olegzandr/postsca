//go:build branches

package main

import "example.org/joint-device"

func main() {
	p := &device.Device{}
	if p.Enabled {
		p.Begin()
	} else {
		p.Finish()
	}
}
