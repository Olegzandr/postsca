package protocol

import (
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"reflect"
	"strings"

	"example.org/postsca-go-analyzer/internal/classmodels"
)

type ParserSourceFile struct {
	Path   string `json:"path"`
	SHA256 string `json:"sha256"`
}
type ParserModelSource struct {
	ID       string `json:"id"`
	Path     string `json:"path"`
	SHA256   string `json:"sha256"`
	Fragment string `json:"fragment"`
}
type ParserDependency struct {
	Module      string             `json:"module"`
	Version     string             `json:"version"`
	Replacement string             `json:"replacement"`
	Files       []ParserSourceFile `json:"files"`
}
type ParserDomain struct {
	Kind         string  `json:"kind"`
	Complete     bool    `json:"complete"`
	ValueBase64  *string `json:"value_base64,omitempty"`
	MinBytes     int     `json:"min_bytes,omitempty"`
	MaxBytes     *int    `json:"max_bytes,omitempty"`
	SuffixBase64 string  `json:"suffix_base64,omitempty"`
}

func (d ParserDomain) MarshalJSON() ([]byte, error) {
	value := map[string]any{"kind": d.Kind, "complete": d.Complete}
	if d.ValueBase64 != nil {
		value["value_base64"] = *d.ValueBase64
	}
	if d.MinBytes != 0 {
		value["min_bytes"] = d.MinBytes
	}
	if d.MaxBytes != nil {
		value["max_bytes"] = *d.MaxBytes
	}
	if d.Kind == "http_body" || d.SuffixBase64 != "" {
		value["suffix_base64"] = d.SuffixBase64
	}
	return json.Marshal(value)
}

type ParserWitness struct {
	RecipeID         string `json:"recipe_id"`
	ByteLength       int    `json:"byte_length"`
	SHA256           string `json:"sha256"`
	SourceByteLength int    `json:"source_byte_length"`
	SourceSHA256     string `json:"source_sha256"`
}
type ParserClassProof struct {
	ModelID          string              `json:"model_id"`
	ModelSHA256      string              `json:"model_sha256"`
	ModelSources     []ParserModelSource `json:"model_sources"`
	Feature          string              `json:"feature"`
	ClassID          string              `json:"class_id"`
	Interpretation   string              `json:"interpretation"`
	ArgumentIndex    int                 `json:"argument_index"`
	PathID           string              `json:"path_id"`
	Scope            string              `json:"scope"`
	Dependency       ParserDependency    `json:"dependency"`
	Domain           ParserDomain        `json:"domain"`
	Witness          *ParserWitness      `json:"witness,omitempty"`
	Constraints      []string            `json:"constraints"`
	TargetEvidence   int                 `json:"target_evidence"`
	ArgumentEvidence int                 `json:"argument_evidence"`
	ChainEvidence    []int               `json:"chain_evidence"`
	Reason           string              `json:"reason"`
}

type ParserDescriptor struct {
	ID             string `json:"id"`
	Feature        string `json:"feature"`
	ClassID        string `json:"class_id"`
	Interpretation string `json:"interpretation"`
	Meaning        string `json:"meaning"`
	Operation      struct {
		Module        string `json:"module"`
		Package       string `json:"package"`
		Symbol        string `json:"symbol"`
		ArgumentIndex int    `json:"argument_index"`
	} `json:"operation"`
	Dependency ParserDependency `json:"dependency"`
	Recipe     struct {
		ID          string `json:"id"`
		Depth       int    `json:"depth"`
		Repetitions int    `json:"repetitions"`
		ByteLength  int    `json:"byte_length"`
		SHA256      string `json:"sha256"`
	} `json:"recipe"`
	Sources []ParserModelSource `json:"sources"`
}

func ParserModel() ParserDescriptor {
	var model ParserDescriptor
	if err := json.Unmarshal(classmodels.DescriptorBytes(), &model); err != nil {
		panic(err)
	}
	return model
}

func ParserClassCapabilities() []Capability {
	m := ParserModel()
	return []Capability{{HandlerID: "data_property.parser_class", Kind: "data_property", Feature: m.Feature, Operator: "matches_class", Interpretation: m.Interpretation, Operand: "literal",
		Binding: CapabilityBinding{Symbol: SymbolSelector{Form: "go_function", Names: []string{m.Operation.Symbol}}, Subject: "argument", At: "same_operation", Source: m.ID}}}
}

func validateParserCapability(c Capability) error {
	if !reflect.DeepEqual(c, ParserClassCapabilities()[0]) {
		return fmt.Errorf("unregistered parser-class capability")
	}
	return nil
}

func MatchesParserClass(condition Condition) bool {
	m, p := ParserModel(), condition.Property
	return condition.Kind == "data_property" && p != nil && p.Subject != nil && p.Subject.Kind == "argument" && p.Expected == nil &&
		p.Feature == m.Feature && p.Operator == "matches_class" && p.Literal == m.ClassID && p.Interpretation == m.Interpretation && condition.Binding.Symbol == m.Operation.Symbol
}

func ParserModelSupported(receipt ParserDependency) bool {
	m := ParserModel()
	return receipt.Module == m.Dependency.Module && receipt.Version == m.Dependency.Version && receipt.Replacement == "" && reflect.DeepEqual(receipt.Files, m.Dependency.Files)
}

func ParserWitnessBytes() ([]byte, error) {
	r := ParserModel().Recipe
	if r.Depth <= 0 || r.Depth > 100000 || r.Repetitions <= 0 || r.Repetitions > 1000 {
		return nil, fmt.Errorf("invalid registered parser recipe")
	}
	line := append([]byte("- "), bytes.Repeat([]byte("["), r.Depth)...)
	line = append(line, bytes.Repeat([]byte("]"), r.Depth)...)
	line = append(line, '\n')
	data := bytes.Repeat(line, r.Repetitions)
	if len(data) != r.ByteLength || digestParserBytes(data) != r.SHA256 {
		return nil, fmt.Errorf("registered parser recipe digest mismatch")
	}
	return data, nil
}
func digestParserBytes(data []byte) string { h := sha256.Sum256(data); return hex.EncodeToString(h[:]) }

func ValidateParserClassProof(proof *ParserClassProof, condition Condition, status string, points []Evidence) error {
	bad := func(s string) error { return fmt.Errorf("parser-class proof: %s", s) }
	m := ParserModel()
	p := condition.Property
	if proof == nil || !MatchesParserClass(condition) {
		return bad("proof does not identify the requested parser condition")
	}
	if proof.ModelID != m.ID || proof.ModelSHA256 != classmodels.ModelSHA256() || !reflect.DeepEqual(proof.ModelSources, m.Sources) {
		return bad("registered model or source references differ")
	}
	if proof.Feature != p.Feature || proof.ClassID != p.Literal || proof.Interpretation != p.Interpretation || proof.ArgumentIndex != p.Subject.Index {
		return bad("profile parameters differ")
	}
	path, err := hex.DecodeString(proof.PathID)
	if err != nil || len(path) != 32 || hex.EncodeToString(path) != proof.PathID {
		return bad("invalid path identifier")
	}
	if proof.Scope != "local_main" && proof.Scope != "admitted_request" && proof.Scope != "test_request" {
		return bad("invalid path scope")
	}
	if strings.TrimSpace(proof.Reason) == "" || proof.Constraints == nil {
		return bad("missing explanation")
	}
	for _, s := range proof.Constraints {
		if strings.TrimSpace(s) == "" {
			return bad("empty constraint")
		}
	}
	if proof.TargetEvidence == proof.ArgumentEvidence || len(proof.ChainEvidence) == 0 || proof.ChainEvidence[len(proof.ChainEvidence)-1] != proof.TargetEvidence {
		return bad("call and argument references are ambiguous")
	}
	seen := map[int]bool{}
	for _, i := range proof.ChainEvidence {
		if seen[i] {
			return bad("duplicate chain reference")
		}
		seen[i] = true
	}
	refs := append(append([]int{}, proof.ChainEvidence...), proof.TargetEvidence, proof.ArgumentEvidence)
	for _, i := range refs {
		if i < 0 || i >= len(points) || points[i].SHA256 == "" {
			return bad("unresolved source reference")
		}
	}
	a, b := points[proof.TargetEvidence], points[proof.ArgumentEvidence]
	if a.File != b.File || a.SHA256 != b.SHA256 {
		return bad("call and argument refer to different source bytes")
	}
	expected := "UNKNOWN"
	applicable := condition.Binding.Module == m.Operation.Module && condition.Binding.Package == m.Operation.Package && p.Subject.Index == m.Operation.ArgumentIndex && ParserModelSupported(proof.Dependency)
	data, err := ParserWitnessBytes()
	if err != nil {
		return err
	}
	var source []byte
	d := proof.Domain
	switch d.Kind {
	case "singleton":
		if !d.Complete || d.ValueBase64 == nil || d.MinBytes != 0 || d.MaxBytes != nil || d.SuffixBase64 != "" {
			return bad("invalid singleton domain")
		}
		value, e := base64.StdEncoding.Strict().DecodeString(*d.ValueBase64)
		if e != nil || base64.StdEncoding.EncodeToString(value) != *d.ValueBase64 {
			return bad("invalid singleton byte encoding")
		}
		flat := true
		for _, b := range value {
			if b >= 128 || b == '[' || b == '{' {
				flat = false
			}
		}
		if applicable {
			if bytes.Equal(value, data) {
				expected = "TRUE"
				source = value
			} else if flat {
				expected = "FALSE"
			}
		}
	case "http_body":
		if !d.Complete || d.ValueBase64 != nil || d.MinBytes < 0 || d.MaxBytes != nil && *d.MaxBytes < d.MinBytes || proof.Scope != "admitted_request" {
			return bad("invalid complete HTTP byte domain")
		}
		suffix, e := base64.StdEncoding.Strict().DecodeString(d.SuffixBase64)
		if e != nil || base64.StdEncoding.EncodeToString(suffix) != d.SuffixBase64 {
			return bad("invalid suffix byte encoding")
		}
		if applicable {
			if d.MaxBytes != nil && *d.MaxBytes < 2-len(suffix) {
				expected = "FALSE"
			} else if bytes.HasSuffix(data, suffix) {
				candidate := data[:len(data)-len(suffix)]
				if len(candidate) >= d.MinBytes && (d.MaxBytes == nil || len(candidate) <= *d.MaxBytes) {
					expected = "TRUE"
					source = candidate
				}
			}
		}
	case "unknown":
		if d.Complete || d.ValueBase64 != nil || d.MinBytes != 0 || d.MaxBytes != nil || d.SuffixBase64 != "" {
			return bad("unknown domain claims bounds")
		}
	default:
		return bad("unregistered byte domain")
	}
	if expected == "TRUE" {
		wanted := &ParserWitness{RecipeID: m.Recipe.ID, ByteLength: len(data), SHA256: digestParserBytes(data), SourceByteLength: len(source), SourceSHA256: digestParserBytes(source)}
		if !reflect.DeepEqual(proof.Witness, wanted) {
			return bad("witness/preimage does not reproduce the pinned recipe")
		}
	} else if proof.Witness != nil {
		return bad("only supported feasible TRUE carries a witness")
	}
	if status != expected {
		return bad("status differs from applicability, domain and witness")
	}
	return nil
}
