//go:build array_copy

package main

import (
	"example.org/stage4-config/journal"
	"example.org/stage4-config/panel"
	"fmt"
)

func main() {
	p := &panel.Panel{}
	q := new(*p)
	q.Cells[0] = true
	j := &journal.Log{}
	k := new(*j)
	k.Cells[0] = true
	shown := p.Show("active")
	committed := j.Commit("active")
	fmt.Println("panel", shown.Cells[0])
	fmt.Println("journal", committed.Cells[0])
}
