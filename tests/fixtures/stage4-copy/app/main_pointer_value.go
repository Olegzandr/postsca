//go:build pointer_value

package main

import (
	"example.org/stage4-config/journal"
	"example.org/stage4-config/panel"
	"fmt"
)

func main() {
	p := &panel.Panel{}
	slot := new(p)
	q := *slot
	q.SetReady(true)
	j := &journal.Log{}
	otherSlot := new(j)
	k := *otherSlot
	k.SetReady(true)
	shown := p.Show("active")
	committed := j.Commit("active")
	fmt.Println("panel", shown.Enabled)
	fmt.Println("journal", committed.Enabled)
}
