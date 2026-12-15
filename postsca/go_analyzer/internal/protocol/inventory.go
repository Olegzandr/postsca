package protocol

import (
	"fmt"
	"reflect"
	"slices"
)

// ReceiverInventory identifies a static allocation site in its builder. It
// describes the configuration at this use if reached, not a runtime object ID.
type ReceiverInventory struct {
	Model     string   `json:"model"`
	Module    string   `json:"module"`
	Version   string   `json:"version"`
	Symbol    string   `json:"symbol"`
	Receiver  string   `json:"receiver_binding"`
	Site      int      `json:"call_evidence"`
	Origin    int      `json:"origin_evidence"`
	Mutations []int    `json:"mutation_evidence"`
	Elements  []string `json:"elements"`
}

// CallCoverage records an invariant for one typed operation in the open
// executable build. Each receiver site refers to the enclosing Basis.Evidence.
type CallCoverage struct {
	Module         string              `json:"module"`
	Package        string              `json:"package"`
	Symbol         string              `json:"symbol"`
	Packages       []string            `json:"packages"`
	Scope          []int               `json:"scope_evidence"`
	CallsComplete  bool                `json:"calls_complete"`
	StatesComplete bool                `json:"states_complete"`
	Sites          []ReceiverInventory `json:"receiver_sites"`
}

const PolicyElements = "bluemonday.policy.allowed_elements"
const PolicyModel = "bluemonday.UGCPolicy/v1.0.15"
const PolicyModule = "github.com/microcosm-cc/bluemonday"
const PolicyReader = "(*Policy).Sanitize"

var policyReaders = [...]string{PolicyReader, "(*Policy).SanitizeBytes", "(*Policy).SanitizeReader", "(*Policy).SanitizeReaderToWriter"}

func IsPolicyReader(symbol string) bool {
	return slices.Contains(policyReaders[:], symbol)
}

func inventoryCapability(symbol string) Capability {
	return Capability{HandlerID: "configuration.receiver_inventory", Kind: "configuration", Feature: PolicyElements,
		Operator: "contains_all", Operand: "literal", Binding: CapabilityBinding{
			Symbol:  SymbolSelector{Form: "go_pointer_method", Names: []string{symbol}},
			Subject: "receiver", At: "same_operation", Source: PolicyModel}}
}

func InventoryCapabilities(legacyOnly bool) []Capability {
	if legacyOnly {
		return []Capability{inventoryCapability(PolicyReader)}
	}
	caps := make([]Capability, 0, len(policyReaders))
	for _, symbol := range policyReaders {
		caps = append(caps, inventoryCapability(symbol))
	}
	return caps
}

func validateInventoryCapability(c Capability) error {
	names := c.Binding.Symbol.Names
	if len(names) != 1 || !IsPolicyReader(names[0]) || !reflect.DeepEqual(c, inventoryCapability(names[0])) {
		return fmt.Errorf("unsupported modeled receiver inventory capability")
	}
	return nil
}
