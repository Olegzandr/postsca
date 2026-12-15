//go:build value_copy

package main

import (
	"example.org/stage4-config/journal"
	"example.org/stage4-config/panel"
	"fmt"
)

func main() {
	p := &panel.Panel{}
	q := *p
	q.SetReady(true)
	j := &journal.Log{}
	k := *j
	k.SetReady(true)
	shown := p.Show("active")
	committed := j.Commit("active")
	fmt.Println("panel", shown.Enabled)
	fmt.Println("journal", committed.Enabled)
}
