package main

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestOrdinaryYAML(t *testing.T) {
	// These ordinary request bytes differ from the literal passed to YAMLToJSON.
	requestBody := "other: input\n"
	req := httptest.NewRequest(http.MethodPost, "/convert", strings.NewReader(requestBody))
	req.Header.Set("Content-Type", "application/yaml")
	rec := httptest.NewRecorder()
	newHandler().ServeHTTP(rec, req)

	observation := map[string]any{
		"request_body":  requestBody,
		"status":        rec.Code,
		"content_type":  rec.Header().Get("Content-Type"),
		"response_body": rec.Body.String(),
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
