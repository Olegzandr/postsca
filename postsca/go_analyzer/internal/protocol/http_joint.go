package protocol

import (
	"encoding/base64"
	"strings"
)

// HTTPExecutionSeed is a replayed typed invocation, not an identity inferred
// from a physical call coordinate or path digest. Its values are read from the
// immutable session parse and the bounded admitted-request interpreter.
type HTTPExecutionSeed struct {
	Model         string             `json:"model"`
	Scope         string             `json:"scope"`
	PathID        string             `json:"path_id"`
	Operation     HTTPSeedOperation  `json:"operation"`
	Declaration   HTTPSeedOperation  `json:"declaration"`
	Call          Evidence           `json:"call"`
	Chain         []Evidence         `json:"chain"`
	Frames        []HTTPSeedFrame    `json:"frames"`
	ReceiverID    *string            `json:"receiver_id"`
	Route         HTTPSeedRoute      `json:"route"`
	Arguments     []HTTPSeedArgument `json:"arguments"`
	ArgumentSites []Evidence         `json:"argument_sites"`
	Domains       []HTTPSeedDomain   `json:"domains"`
}
type HTTPSeedOperation struct {
	Module  string `json:"module"`
	Package string `json:"package"`
	Symbol  string `json:"symbol"`
}
type HTTPSeedFrame struct {
	Function string               `json:"function"`
	Values   []HTTPSeedNamedValue `json:"values"`
}
type HTTPSeedNamedValue struct {
	Name  string `json:"name"`
	Value string `json:"value"`
}
type HTTPSeedRoute struct {
	MuxID     string   `json:"mux_id"`
	Handler   string   `json:"handler"`
	Pattern   string   `json:"pattern"`
	RequestID string   `json:"request_id"`
	SourceID  string   `json:"source_id"`
	Serving   Evidence `json:"serving"`
}

func IsHTTPQuerySource(id string) bool { return strings.HasPrefix(id, "http-query/") }

func (r HTTPSeedRoute) QuerySourcePrefix() string {
	encode := base64.RawURLEncoding.EncodeToString
	return "http-query/" + encode([]byte(r.RequestID)) + "/" + encode([]byte(r.SourceID)) + "/"
}

func (r HTTPSeedRoute) OwnsQuerySource(id string) bool {
	key, ok := strings.CutPrefix(id, r.QuerySourcePrefix())
	if !ok || r.RequestID == "" || r.SourceID == "" {
		return false
	}
	raw, err := base64.RawURLEncoding.Strict().DecodeString(key)
	return err == nil && base64.RawURLEncoding.EncodeToString(raw) == key
}

type HTTPSeedArgument struct {
	Kind         string `json:"kind"`
	SourceID     string `json:"source_id"`
	ValueBase64  string `json:"value_base64"`
	SuffixBase64 string `json:"suffix_base64"`
	Identity     bool   `json:"identity"`
	ObjectID     string `json:"object_id"`
}
type HTTPSeedDomain struct {
	SourceID    string     `json:"source_id"`
	MinBytes    int        `json:"min_bytes"`
	MaxBytes    *int       `json:"max_bytes"`
	Constraints []Evidence `json:"constraints"`
}
type HTTPCaseProof struct {
	Model         string             `json:"model"`
	CaseRef       string             `json:"case_ref"`
	RequestID     string             `json:"request_id"`
	SnapshotID    string             `json:"snapshot_id"`
	Kind          string             `json:"kind"`
	ArgumentIndex *int               `json:"argument_index"`
	Seed          *HTTPExecutionSeed `json:"seed"`
}
type HTTPJointWitness struct {
	Kind             string  `json:"kind"`
	ValueBase64      *string `json:"value_base64,omitempty"`
	RecipeID         string  `json:"recipe_id,omitempty"`
	ByteLength       int     `json:"byte_length"`
	SHA256           string  `json:"sha256"`
	SourceByteLength int     `json:"source_byte_length"`
	SourceSHA256     string  `json:"source_sha256"`
}
