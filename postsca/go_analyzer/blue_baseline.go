package main

import (
	"example.org/postsca-go-analyzer/internal/policyconfig"
	"example.org/postsca-go-analyzer/internal/program"
	"golang.org/x/tools/go/packages"
)

// The compatibility collector and the session registry share the audited bytes.
func blueBaselineFor(s *program.Session, all []*packages.Package) blueBaseline {
	return policyconfig.For(s, all)
}
