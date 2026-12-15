package main

import (
	"os"

	"example.org/stage4-values/alpha"
	"example.org/stage4-values/beta"
	"example.org/stage4-values/model"
)

func increment(value int) int {
	out := value + 1
	return out
}

func main() {
	start := 4
	n := increment(start)
	key := "selected"
	p := model.Packet{
		Flag:      true,
		Limit:     n,
		Alternate: 2,
		Text:      "ёл",
		JSON:      `["blue", "red"]`,
		Labels:    []string{"blue", "red", "blue"},
		ByKey:     map[string]string{"key": "literal", "selected": "chosen"},
		Unknown:   os.Getenv("PROP_TEST"),
	}
	alpha.Accept(p, key)
	beta.Store(p, key)
}
