//go:build !zero && !alias && !distinct && !copy && !late && !branches && !unknown && !independent

package main

import (
	"example.org/stage4-config/journal"
	"example.org/stage4-config/panel"
)

func main() {
	p := panel.New()
	j := journal.New()
	p.SetReady(true)
	j.SetReady(true)
	p.SetOption("active", "large")
	j.SetOption("active", "large")
	p.Show("active")
	j.Commit("active")
}
