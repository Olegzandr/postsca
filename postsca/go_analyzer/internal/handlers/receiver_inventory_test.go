package handlers

import (
	"testing"

	"example.org/postsca-go-analyzer/internal/protocol"
)

func TestInventoryNegotiationAndExactQuery(t *testing.T) {
	names := []string{protocol.PolicyReader, "(*Policy).SanitizeBytes", "(*Policy).SanitizeReader", "(*Policy).SanitizeReaderToWriter"}
	for _, enabled := range []bool{false, true} {
		advertised := map[string]protocol.Capability{}
		for _, c := range SessionWithInventory(true, enabled).Capabilities() {
			if c.HandlerID == "configuration.receiver_inventory" {
				if len(c.Binding.Symbol.Names) != 1 {
					t.Fatalf("inventory descriptor must identify one operation: %+v", c.Binding)
				}
				advertised[c.Binding.Symbol.Names[0]] = c
			}
		}
		if !enabled {
			if len(advertised) != 0 {
				t.Fatal("receiver inventory advertised without negotiation")
			}
			continue
		}
		if len(advertised) != len(names) {
			t.Fatalf("unexpected advertised inventory readers: %v", advertised)
		}
		for _, name := range names {
			cap := advertised[name]
			query := protocol.Condition{Kind: "configuration", Binding: protocol.Binding{Module: protocol.PolicyModule, Package: protocol.PolicyModule, Symbol: name},
				Property: &protocol.PropertyCheck{Feature: protocol.PolicyElements, Operator: "contains_all", Subject: &protocol.ValueSelector{Kind: "receiver"}, Literal: []any{"p"}}}
			if !cap.Matches(query) {
				t.Fatalf("the exact reader %s was not advertised", name)
			}
			for other, descriptor := range advertised {
				if other != name && descriptor.Matches(query) {
					t.Fatalf("reader %s matched descriptor for %s", name, other)
				}
			}
			for _, binding := range []protocol.Binding{
				{Module: "example.org/unrelated", Package: protocol.PolicyModule, Symbol: name},
				{Module: protocol.PolicyModule, Package: protocol.PolicyModule + "/other", Symbol: name},
				{Module: protocol.PolicyModule, Package: protocol.PolicyModule, Symbol: "(*Other).Sanitize"},
			} {
				query.Binding = binding
				if cap.Matches(query) {
					t.Fatalf("reader %s matched unrelated binding %+v", name, binding)
				}
			}
		}
	}
}
