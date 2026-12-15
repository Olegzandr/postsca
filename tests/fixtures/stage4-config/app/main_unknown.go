//go:build unknown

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
	indirect(&j.Enabled)
	p.Show("active")
	j.Commit("active")
}
