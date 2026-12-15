package bridge

import (
	"example.org/joint-device"
	"example.org/stage3-operation/api"
)

func Visit() {
	api.Record()
	var d device.Device
	d.Begin()
}
