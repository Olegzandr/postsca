package main

import (
	"os"
	"slices"

	"example.org/ci-trials/audit"
	"example.org/ci-trials/display"
	"example.org/ci-trials/input"
	"example.org/ci-trials/observe"
)

// These are finite local test domains, not a model of all possible strings.
func main() {
	if len(os.Args) < 4 {
		panic("expected a predefined variant, run id and finite-domain interventions")
	}
	variant, runID := os.Args[1], os.Args[2]
	domain := []string{"left", "right"}
	inputs := os.Args[3:]
	needed := len(domain)
	if variant == "partial" {
		needed = 1
	}
	if len(inputs) != needed {
		panic("incorrect number of interventions for this variant")
	}
	for i, value := range inputs {
		if !slices.Contains(domain, value) || slices.Contains(inputs[:i], value) {
			panic("intervention outside the fixed trial domain or duplicated")
		}
	}
	observe.Start(runID, variant, domain)
	for _, value := range inputs {
		s := input.Read(value)
		out := s
		switch variant {
		case "direct", "rights-unknown", "partial", "confounded":
		case "suffix":
			out = s + "!"
		case "literal":
			out = "fixed"
		default:
			panic("unknown test variant")
		}
		display.Show(out)
		audit.Log("entry", out)
	}
}
