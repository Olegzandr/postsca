//go:build map_shared

package main

import (
	"example.org/stage4-config/journal"
	"example.org/stage4-config/panel"
	"fmt"
)

func main() {
	p := &panel.Panel{Flags: map[string]bool{"active": false}}
	q := new(*p)
	q.Flags["active"] = true
	j := &journal.Log{Flags: map[string]bool{"active": false}}
	k := new(*j)
	k.Flags["active"] = true
	shown := p.Show("active")
	committed := j.Commit("active")
	fmt.Println("panel", shown.Flags["active"])
	fmt.Println("journal", committed.Flags["active"])
}
