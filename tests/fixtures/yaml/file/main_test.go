package main

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestOrdinaryYAML(t *testing.T) {
	// This file is a functional-test fixture, not evidence about deployment.
	fileBody := "key: value\n"
	path := filepath.Join(t.TempDir(), "ordinary.yaml")
	if err := os.WriteFile(path, []byte(fileBody), 0600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("YAML_INPUT_PATH", path)
	requestBody := "other: input\n"
	req := httptest.NewRequest(http.MethodPost, "/convert", strings.NewReader(requestBody))
	req.Header.Set("Content-Type", "application/yaml")
	rec := httptest.NewRecorder()
	newHandler().ServeHTTP(rec, req)

	observation := map[string]any{
		"request_body":                       requestBody,
		"test_file_body":                     fileBody,
		"test_fixture_is_deployment_context": false,
		"status":                             rec.Code,
		"content_type":                       rec.Header().Get("Content-Type"),
		"response_body":                      rec.Body.String(),
	}
	encoded, err := json.Marshal(observation)
	if err != nil {
		t.Fatal(err)
	}
	t.Logf("handler_observation=%s", encoded)
	if rec.Code != http.StatusOK || rec.Header().Get("Content-Type") != "application/json" || rec.Body.String() != `{"key":"value"}` {
		t.Fatalf("unexpected response: %s", encoded)
	}
}
