package classmodels

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
)

// ByteDomain is an established set at one selected call argument. http_body
// denotes {body+Suffix | MinBytes <= len(body) <= MaxBytes}, not trial samples.
type ByteDomain struct {
	Kind     string
	Complete bool
	Value    []byte
	MinBytes int64
	MaxBytes *int64
	Suffix   []byte
}

type Witness struct {
	RecipeID, SHA256, SourceSHA256 string
	ByteLength, SourceByteLength   int
}

type Evaluation struct {
	Status, Reason string
	Witness        *Witness
}

func Hash(data []byte) string {
	digest := sha256.Sum256(data)
	return hex.EncodeToString(digest[:])
}

// WitnessBytes materializes only the fixed upstream regression recipe. It
// never executes a YAML parser, measures a runtime, or invents a threshold.
func (m Model) WitnessBytes() ([]byte, error) {
	r := m.Recipe
	if r.Depth != 10000 || r.Repetitions != 51 || r.ByteLength != 1020153 {
		return nil, fmt.Errorf("unrecognized finite upstream recipe parameters")
	}
	line := append([]byte("- "), bytes.Repeat([]byte("["), r.Depth)...)
	line = append(line, bytes.Repeat([]byte("]"), r.Depth)...)
	line = append(line, '\n')
	value := bytes.Repeat(line, r.Repetitions)
	if len(value) != r.ByteLength || Hash(value) != r.SHA256 {
		return nil, fmt.Errorf("upstream recipe does not match its checked byte length and SHA-256")
	}
	return value, nil
}

// SafeFlatASCII is a deliberately narrow, proven nonmember subset: without
// literal flow openers, this ASCII input cannot enter nested flow collections.
// Non-ASCII encodings and other unwitnessed values are not declared safe.
func SafeFlatASCII(value []byte) bool {
	for _, b := range value {
		if b >= 0x80 || b == '[' || b == '{' {
			return false
		}
	}
	return true
}

func (m Model) Evaluate(interpretation string, domain ByteDomain) Evaluation {
	unknown := func(reason string) Evaluation { return Evaluation{Status: "UNKNOWN", Reason: reason} }
	if interpretation != m.Interpretation {
		return unknown("The registered parser model does not support this interpretation")
	}
	if !domain.Complete {
		return unknown("The selected argument domain is not established on this execution path")
	}
	if domain.MinBytes < 0 || domain.MaxBytes != nil && *domain.MaxBytes < domain.MinBytes {
		return unknown("The source constraints do not establish a nonempty continuation domain")
	}
	witness, err := m.WitnessBytes()
	if err != nil {
		return unknown(err.Error())
	}
	makeWitness := func(source []byte) *Witness {
		return &Witness{RecipeID: m.Recipe.ID, SHA256: m.Recipe.SHA256, ByteLength: len(witness), SourceByteLength: len(source), SourceSHA256: Hash(source)}
	}
	switch domain.Kind {
	case "singleton":
		if SafeFlatASCII(domain.Value) {
			return Evaluation{Status: "FALSE", Reason: "The exact ASCII argument contains neither '[' nor '{'; the pinned scanner cannot enter nested flow collections on this value. This excludes this class on this call, not every YAML vulnerability scenario"}
		}
		if bytes.Equal(domain.Value, witness) {
			return Evaluation{Status: "TRUE", Reason: "The exact argument equals the source-backed finite nested-flow regression for the audited scanner implementation", Witness: makeWitness(domain.Value)}
		}
		return unknown("The exact value is outside the proven flat-ASCII subset and is not the registered finite witness; this does not establish membership or nonmembership of the whole class")
	case "http_body":
		if domain.MaxBytes != nil && *domain.MaxBytes < 2-int64(len(domain.Suffix)) {
			return Evaluation{Status: "FALSE", Reason: "Every output has fewer than two bytes, so it cannot contain two nested flow-opening codepoints. This is a structural necessary condition, not a CPU or depth threshold"}
		}
		if !bytes.HasSuffix(witness, domain.Suffix) {
			return unknown("The known suffix excludes the registered witness; other members of the parser-dependent class have not been excluded")
		}
		source := bytes.TrimSuffix(witness, domain.Suffix)
		if int64(len(source)) < domain.MinBytes || domain.MaxBytes != nil && int64(len(source)) > *domain.MaxBytes {
			return unknown("Same-path length constraints exclude the registered finite witness, but no class-wide disjointness proof follows from that failure")
		}
		return Evaluation{Status: "TRUE", Reason: "The source-backed finite witness has an exact admitted HTTP-body preimage that satisfies every established same-path bound and known suffix; the pinned scanner implementation supplies the membership basis", Witness: makeWitness(source)}
	default:
		return unknown("No complete supported byte-domain model is available for this argument")
	}
}
