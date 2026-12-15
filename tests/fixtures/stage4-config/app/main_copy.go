//go:build copy

package main

import (
	"example.org/stage4-config/journal"
	"example.org/stage4-config/panel"
)

func main() {
	p := panel.New()
	j := journal.New()
	pc := *p
	jc := *j
	pc.SetReady(true)
	jc.SetReady(true)
	p.Show("active")
	j.Commit("active")
}
