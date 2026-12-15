// Package snapshotreview runs the reproducible source-mutation controls used by
// tests and the review command. It never supplies predefined analyzer responses.
package snapshotreview

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"example.org/postsca-go-analyzer/internal/handlers"
	"example.org/postsca-go-analyzer/internal/program"
	"example.org/postsca-go-analyzer/internal/protocol"
)

const module = "example.org/snapshot-control"
const modFile = "module " + module + "\n\ngo 1.26.0\n"
const absentSource = "package main\n\nfunc First() {}\n\nfunc main() {}\n"
const presentSource = "package main\n\nfunc First() {}\n\nfunc main() {\n\tFirst()\n}\n"
const lineSource = "package main\n\nfunc First() {}\n\n//line missing-generated-input.go:500\nfunc main() {\n\tFirst()\n}\n"

type Case struct {
	Name                  string `json:"name"`
	Status                string `json:"status"`
	Error                 string `json:"error,omitempty"`
	OriginalSource        string `json:"original_source"`
	ChangedSource         string `json:"changed_source"`
	AnalyzedProject       string `json:"analyzed_project"`
	OriginalSHA256        string `json:"original_sha256"`
	ChangedSHA256         string `json:"changed_sha256"`
	ExpectedSnapshot      string `json:"expected_snapshot_status"`
	ActualSnapshot        string `json:"actual_snapshot_status"`
	ExpectedFresh         string `json:"expected_fresh_status"`
	ActualFresh           string `json:"actual_fresh_status"`
	ResponseSHA256        string `json:"response_sha256"`
	RepeatResponseSHA256  string `json:"repeat_response_sha256"`
	RepeatByteIdentical   bool   `json:"repeat_byte_identical"`
	PhysicalCallLine      int    `json:"physical_call_line,omitempty"`
	EvidenceContentSource string `json:"evidence_content_source"`
	Request               string `json:"request"`
	Response              string `json:"response"`
	RepeatResponse        string `json:"repeat_response"`
	FreshRequest          string `json:"fresh_request"`
	FreshResponse         string `json:"fresh_response"`
}

type Report struct {
	Status string `json:"status"`
	Model  string `json:"model"`
	Cases  []Case `json:"cases"`
}

func Names() []string {
	return []string{"add_call", "remove_call", "unchanged", "line_directive"}
}

func sources(name string) (before, after, saved, fresh string, err error) {
	switch name {
	case "add_call":
		return absentSource, presentSource, "FALSE", "TRUE", nil
	case "remove_call":
		return presentSource, absentSource, "TRUE", "FALSE", nil
	case "unchanged":
		return presentSource, presentSource, "TRUE", "TRUE", nil
	case "line_directive":
		return lineSource, lineSource, "TRUE", "TRUE", nil
	default:
		return "", "", "", "", fmt.Errorf("unknown snapshot control %q", name)
	}
}

func digest(raw []byte) string {
	sum := sha256.Sum256(raw)
	return hex.EncodeToString(sum[:])
}

func write(path string, raw []byte) error {
	if err := os.MkdirAll(filepath.Dir(path), 0755); err != nil {
		return err
	}
	return os.WriteFile(path, raw, 0644)
}

func encoded(value any) ([]byte, error) {
	raw, err := json.MarshalIndent(value, "", "  ")
	return append(raw, '\n'), err
}

func writeJSON(path string, value any) error {
	raw, err := encoded(value)
	if err != nil {
		return err
	}
	return write(path, raw)
}

func requestFor(project, id string) protocol.ConditionRequest {
	return protocol.ConditionRequest{ProtocolVersion: protocol.Version, RequestID: id,
		ProjectRef: protocol.ProjectRef{Directory: project, Package: ".", Tags: []string{}},
		Condition: protocol.Condition{ID: "called", Kind: "operation", State: "present",
			Binding: protocol.Binding{ID: "target", ComponentID: "control", Module: module, Package: module, Symbol: "First"}}}
}

func validateResponse(response protocol.ConditionResponse, request protocol.ConditionRequest,
	status, project, source string) error {
	if response.ProtocolVersion != protocol.Version || response.RequestID != request.RequestID || response.Status != status {
		return fmt.Errorf("unexpected response: expected %s with request_id %s, got %+v", status, request.RequestID, response)
	}
	if len(response.Basis.Evidence) == 0 {
		return fmt.Errorf("response is missing source evidence")
	}
	expectedCode := "typed_call_present"
	if status == "FALSE" {
		expectedCode = "typed_call_absent"
	}
	if response.Basis.Code != expectedCode {
		return fmt.Errorf("unexpected basis: %s", response.Basis.Code)
	}
	lines := strings.Split(source, "\n")
	for _, item := range response.Basis.Evidence {
		if filepath.Clean(item.File) != filepath.Join(project, "main.go") || item.SHA256 != digest([]byte(source)) {
			return fmt.Errorf("evidence does not identify the parsed source bytes: %+v", item)
		}
		if item.Line < 1 || item.Line > len(lines) || item.Column < 1 || item.Column > len(lines[item.Line-1])+1 {
			return fmt.Errorf("evidence has invalid physical coordinates: %+v", item)
		}
		if status == "TRUE" && strings.TrimSpace(lines[item.Line-1]) != "First()" {
			return fmt.Errorf("positive evidence must anchor the physical call line: %+v", item)
		}
	}
	return nil
}

// RunCase loads the before project, modifies the same physical main.go, then
// obtains real registry responses from both the saved and a fresh Session.
// root must be empty; all before/after inputs and outputs remain available.
func RunCase(ctx context.Context, root, name string) (result Case, failure error) {
	before, after, expectedSaved, expectedFresh, err := sources(name)
	if err != nil {
		return result, err
	}
	root, err = filepath.Abs(root)
	if err != nil {
		return result, err
	}
	if entries, readErr := os.ReadDir(root); readErr == nil && len(entries) != 0 {
		return result, fmt.Errorf("control output directory is not empty: %s", root)
	} else if readErr != nil && !os.IsNotExist(readErr) {
		return result, readErr
	}
	project := filepath.Join(root, "project")
	result = Case{Name: name, Status: "failed", OriginalSource: "before/main.go", ChangedSource: "after/main.go",
		AnalyzedProject: "project", OriginalSHA256: digest([]byte(before)), ChangedSHA256: digest([]byte(after)),
		ExpectedSnapshot: expectedSaved, ExpectedFresh: expectedFresh, EvidenceContentSource: "before/main.go",
		Request: "request.json", Response: "response.json", RepeatResponse: "repeat-response.json",
		FreshRequest: "fresh-request.json", FreshResponse: "fresh-response.json"}
	defer func() {
		if failure != nil {
			result.Error = failure.Error()
		}
		if err := writeJSON(filepath.Join(root, "case.json"), result); failure == nil && err != nil {
			result.Status = "failed"
			result.Error = err.Error()
			failure = err
		}
	}()
	for folder, source := range map[string]string{"before": before, "after": after, "project": before} {
		if err := write(filepath.Join(root, folder, "go.mod"), []byte(modFile)); err != nil {
			return result, err
		}
		if err := write(filepath.Join(root, folder, "main.go"), []byte(source)); err != nil {
			return result, err
		}
	}
	request := requestFor(project, "snapshot-"+name)
	if err := writeJSON(filepath.Join(root, "request.json"), request); err != nil {
		return result, err
	}
	session := program.NewSession(request.ProjectRef)
	if _, _, err := session.Load(ctx); err != nil {
		return result, fmt.Errorf("load original source: %w", err)
	}
	if err := write(filepath.Join(project, "main.go"), []byte(after)); err != nil {
		return result, err
	}
	registry := handlers.DefaultRegistry()
	response := registry.Check(ctx, session, request)
	repeated := registry.Check(ctx, session, request)
	responseBytes, err := encoded(response)
	if err != nil {
		return result, err
	}
	repeatBytes, err := encoded(repeated)
	if err != nil {
		return result, err
	}
	for filename, raw := range map[string][]byte{"response.json": responseBytes, "repeat-response.json": repeatBytes} {
		if err := write(filepath.Join(root, filename), raw); err != nil {
			return result, err
		}
	}
	result.ActualSnapshot = response.Status
	result.ResponseSHA256, result.RepeatResponseSHA256 = digest(responseBytes), digest(repeatBytes)
	result.RepeatByteIdentical = bytes.Equal(responseBytes, repeatBytes)
	if !result.RepeatByteIdentical {
		return result, fmt.Errorf("reusing the same Session/request changed response bytes")
	}
	if err := validateResponse(response, request, expectedSaved, project, before); err != nil {
		return result, err
	}
	if expectedSaved == "TRUE" {
		result.PhysicalCallLine = response.Basis.Evidence[0].Line
	}
	freshRequest := requestFor(project, "snapshot-"+name+"-fresh")
	fresh := registry.Check(ctx, program.NewSession(freshRequest.ProjectRef), freshRequest)
	if err := writeJSON(filepath.Join(root, "fresh-request.json"), freshRequest); err != nil {
		return result, err
	}
	if err := writeJSON(filepath.Join(root, "fresh-response.json"), fresh); err != nil {
		return result, err
	}
	result.ActualFresh = fresh.Status
	if err := validateResponse(fresh, freshRequest, expectedFresh, project, after); err != nil {
		return result, err
	}
	current, err := os.ReadFile(filepath.Join(project, "main.go"))
	if err != nil || !bytes.Equal(current, []byte(after)) {
		return result, fmt.Errorf("control's modified source unexpectedly changed: %v", err)
	}
	result.Status = "passed"
	return result, nil
}

// RunAll preserves the full review artifacts. Existing nonempty output is never
// overwritten, so the caller chooses a fresh directory for every reproduction.
func RunAll(ctx context.Context, root string) (Report, error) {
	report := Report{Status: "passed", Model: "Each Session analyzes its exact parsed source snapshot; fresh Session observes edits", Cases: []Case{}}
	if entries, err := os.ReadDir(root); err == nil && len(entries) != 0 {
		report.Status = "failed"
		return report, fmt.Errorf("output directory is not empty: %s", root)
	} else if err != nil && !os.IsNotExist(err) {
		report.Status = "failed"
		return report, err
	}
	var firstError error
	for _, name := range Names() {
		result, err := RunCase(ctx, filepath.Join(root, name), name)
		for _, path := range []*string{&result.OriginalSource, &result.ChangedSource, &result.AnalyzedProject,
			&result.EvidenceContentSource, &result.Request, &result.Response, &result.RepeatResponse,
			&result.FreshRequest, &result.FreshResponse} {
			if *path != "" {
				*path = filepath.ToSlash(filepath.Join(name, *path))
			}
		}
		report.Cases = append(report.Cases, result)
		if err != nil && firstError == nil {
			firstError = fmt.Errorf("%s: %w", name, err)
			report.Status = "failed"
		}
	}
	if err := writeJSON(filepath.Join(root, "runs.json"), report); err != nil {
		report.Status = "failed"
		return report, err
	}
	return report, firstError
}
