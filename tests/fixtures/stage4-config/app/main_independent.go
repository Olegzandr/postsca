//go:build independent

package main

import (
	"example.org/stage4-config/journal"
	"example.org/stage4-config/panel"
)

func change(v *bool) { *v = true }

func main() {
	p := panel.New()
	j := journal.New()
	indirect := change
	indirect(&p.Enabled)
	j.SetReady(true)
	p.Show("active")
	j.Commit("active")
}
