package program

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"strings"
)

// ContextIdentity contains stable recording identifiers. Session nonces are
// added to individual requests after the recording is attached.
type ContextIdentity struct {
	TargetID        string `json:"target_id"`
	BuildID         string `json:"build_id"`
	ConfigurationID string `json:"configuration_id"`
	SourceID        string `json:"snapshot_id"`
}

type ContextValue struct {
	ID, Root   string
	Path       []string
	Value      any
	Provenance map[string]any
	Pointer    string `json:"-"`
	Eligible   bool   `json:"-"`
}

type TargetContext struct {
	ContextIdentity
	Values       []ContextValue
	Path, SHA256 string `json:"-"`
}

// Bind the checked context document to the actual selected target, preserving
// the numeric tokens used by access-decision mappings and property comparators.
func NewTargetContext(text, path string, expected ContextIdentity) (*TargetContext, error) {
	t := TargetContext{Path: path}
	decoder := json.NewDecoder(strings.NewReader(strings.TrimPrefix(text, "\ufeff")))
	decoder.UseNumber()
	if err := decoder.Decode(&t); err != nil {
		return nil, err
	}
	hash := sha256.Sum256([]byte(text))
	t.SHA256 = hex.EncodeToString(hash[:])
	for _, pair := range []struct{ field, actual, expected string }{
		{"target_id", t.TargetID, expected.TargetID}, {"build_id", t.BuildID, expected.BuildID},
		{"configuration_id", t.ConfigurationID, expected.ConfigurationID}, {"snapshot_id", t.SourceID, expected.SourceID},
	} {
		if pair.actual != pair.expected {
			return nil, fmt.Errorf("context /%s %q differs from selected target %q", pair.field, pair.actual, pair.expected)
		}
	}
	seen := make(map[string]bool)
	for i := range t.Values {
		v := &t.Values[i]
		v.Pointer = fmt.Sprintf("/values/%d", i)
		if seen[v.ID] {
			return nil, fmt.Errorf("duplicate observation ID at %s/id", v.Pointer)
		}
		seen[v.ID] = true
		v.Eligible = v.Provenance["origin"] == "target"
		if link, ok := v.Provenance["target_link"].(map[string]any); ok {
			if link["target_id"] != t.TargetID || link["build_id"] != t.BuildID ||
				link["configuration_id"] != t.ConfigurationID || link["snapshot_id"] != t.SourceID ||
				link["relation"] != "same_property_value" {
				return nil, fmt.Errorf("source link at %s/provenance/target_link differs from selected target", v.Pointer)
			}
			v.Eligible = true
		}
	}
	return &t, nil
}
