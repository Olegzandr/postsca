//go:build slice_shared

package main

import (
	"example.org/stage4-config/journal"
	"example.org/stage4-config/panel"
	"fmt"
)

func main() {
	p := &panel.Panel{Bits: []bool{false}}
	q := new(*p)
	q.Bits[0] = true
	j := &journal.Log{Bits: []bool{false}}
	k := new(*j)
	k.Bits[0] = true
	shown := p.Show("active")
	committed := j.Commit("active")
	fmt.Println("panel", shown.Bits[0])
	fmt.Println("journal", committed.Bits[0])
}
