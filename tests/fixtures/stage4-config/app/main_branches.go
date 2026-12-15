//go:build branches

package main

import (
	"os"

	"example.org/stage4-config/journal"
	"example.org/stage4-config/panel"
)

func main() {
	p := panel.New()
	j := journal.New()
	if os.Getenv("SHOW_OPTIONS") != "" {
		p.SetReady(true)
		j.SetReady(true)
		p.SetOption("active", "large")
		j.SetOption("active", "large")
	} else {
		p.Show("active")
		j.Commit("active")
	}
}
