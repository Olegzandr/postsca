//go:build distinct

package main

import (
	"example.org/stage4-config/journal"
	"example.org/stage4-config/panel"
)

func main() {
	p := panel.New()
	j := journal.New()
	pp := panel.New()
	jj := journal.New()
	pp.SetReady(true)
	jj.SetReady(true)
	pp.SetOption("active", "large")
	jj.SetOption("active", "large")
	p.Show("active")
	j.Commit("active")
}
