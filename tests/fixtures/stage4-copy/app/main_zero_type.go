//go:build zero_type

package main

import (
	"example.org/stage4-config/journal"
	"example.org/stage4-config/panel"
	"fmt"
)

func main() {
	p := new(panel.Panel)
	j := new(journal.Log)
	shown := p.Show("active")
	committed := j.Commit("active")
	fmt.Println("panel", shown.Enabled)
	fmt.Println("journal", committed.Enabled)
}
