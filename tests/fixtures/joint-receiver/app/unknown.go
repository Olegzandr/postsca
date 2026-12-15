//go:build unknown

package main

import "example.org/joint-device"

func main() {
	p := &device.Device{}
	p.Begin()
	q := choose(p)
	q.Finish()
}

func choose(p *device.Device) *device.Device {
	if p.Enabled {
		return p
	}
	return new(device.Device)
}
