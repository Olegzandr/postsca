package main

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
)

// TestSafeHTML checks ordinary handler functionality; it is not an XSS test.
func TestSafeHTML(t *testing.T) {
	const input = "<p>test</p>"
	form := url.Values{"body": {input}}
	req := httptest.NewRequest(http.MethodPost, "/", strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	rec := httptest.NewRecorder()
	newHandler().ServeHTTP(rec, req)

	record := struct {
		Input       string `json:"input"`
		Output      string `json:"output"`
		Status      int    `json:"status"`
		ContentType string `json:"content_type"`
	}{input, rec.Body.String(), rec.Code, rec.Header().Get("Content-Type")}
	data, err := json.Marshal(record)
	if err != nil {
		t.Fatal(err)
	}
	t.Logf("handler_observation=%s", data)
	if rec.Code != http.StatusOK {
		t.Errorf("status = %d; want %d", rec.Code, http.StatusOK)
	}
	if got := rec.Header().Get("Content-Type"); got != "text/html" {
		t.Errorf("Content-Type = %q; want text/html", got)
	}
	if got := rec.Body.String(); got != input {
		t.Errorf("body = %q; want %q", got, input)
	}
}
