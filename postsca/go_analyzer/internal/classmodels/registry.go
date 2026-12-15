// Package classmodels contains explicit, independently versioned data-class
// models. It has no CVE, project-name, planner or parser-execution dependency.
package classmodels

import (
	"crypto/sha256"
	_ "embed"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"slices"
)

const ModelID = "yaml.scanner.simple_key_flow/1"

//go:embed yaml_scanner_model.json
var descriptorBytes []byte

type SourceFile struct {
	Path   string `json:"path"`
	SHA256 string `json:"sha256"`
}

type ModelSource struct {
	ID       string `json:"id"`
	Path     string `json:"path"`
	SHA256   string `json:"sha256"`
	Fragment string `json:"fragment"`
}

type Operation struct {
	Module        string `json:"module"`
	Package       string `json:"package"`
	Symbol        string `json:"symbol"`
	ArgumentIndex int    `json:"argument_index"`
}

type Dependency struct {
	Module  string       `json:"module"`
	Version string       `json:"version"`
	Files   []SourceFile `json:"files"`
}

type Recipe struct {
	ID          string `json:"id"`
	Depth       int    `json:"depth"`
	Repetitions int    `json:"repetitions"`
	ByteLength  int    `json:"byte_length"`
	SHA256      string `json:"sha256"`
}

type Model struct {
	ID             string        `json:"id"`
	Feature        string        `json:"feature"`
	ClassID        string        `json:"class_id"`
	Interpretation string        `json:"interpretation"`
	Meaning        string        `json:"meaning"`
	Operation      Operation     `json:"operation"`
	Dependency     Dependency    `json:"dependency"`
	Recipe         Recipe        `json:"recipe"`
	Sources        []ModelSource `json:"sources"`
}

func DescriptorBytes() []byte { return slices.Clone(descriptorBytes) }

func ModelSHA256() string {
	digest := sha256.Sum256(descriptorBytes)
	return hex.EncodeToString(digest[:])
}

func Descriptor() Model {
	var model Model
	if err := json.Unmarshal(descriptorBytes, &model); err != nil {
		panic(err) // embedded reviewed resource, checked by tests
	}
	return model
}

func Registered() []Model { return []Model{Descriptor()} }

func Lookup(feature, operator, classID string) (Model, bool) {
	for _, model := range Registered() {
		if model.Feature == feature && operator == "matches_class" && model.ClassID == classID {
			return model, true
		}
	}
	return Model{}, false
}

// VerifyDependency requires the exact parsed production file set. A matching
// scanner alone cannot establish the behavior of a modified reader/decoder.
func (m Model) VerifyDependency(module, version, replacement string, files []SourceFile) error {
	if module != m.Dependency.Module || version != m.Dependency.Version || replacement != "" {
		return fmt.Errorf("parser model %s supports the audited %s@%s without replacement; actual owner is %s@%s replacement=%q", m.ID, m.Dependency.Module, m.Dependency.Version, module, version, replacement)
	}
	if len(files) != len(m.Dependency.Files) {
		return fmt.Errorf("parser model requires exactly %d parsed production files; actual snapshot has %d", len(m.Dependency.Files), len(files))
	}
	actual := map[string]string{}
	for _, file := range files {
		if _, duplicate := actual[file.Path]; duplicate {
			return fmt.Errorf("duplicate production file %s in the parsed package", file.Path)
		}
		actual[file.Path] = file.SHA256
	}
	for _, expected := range m.Dependency.Files {
		if actual[expected.Path] != expected.SHA256 {
			return fmt.Errorf("parser source snapshot differs from the audited implementation at %s", expected.Path)
		}
	}
	return nil
}
