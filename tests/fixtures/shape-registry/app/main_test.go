package main

import (
	"encoding/json"
	"net/http/httptest"
	"strings"
	"testing"
)

// This observes concrete local requests. It is not an inference of arbitrary
// client authority, network exposure, class feasibility, or a CVE verdict.
func TestOrdinaryShapeRequests(t *testing.T) {
	t.Setenv("SHAPE_CHOICE", "no")
	for _, body := range []string{"", "x", "[]", `["ok"]`, `["long-value"]`} {
		w := httptest.NewRecorder()
		newHandler().ServeHTTP(w, httptest.NewRequest("POST", "/", strings.NewReader(body)))
		if mode == "small" && len(body) > 1 || mode == "large" && len(body) > 8 {
			if w.Body.Len() != 0 {
				t.Fatal("rejected request reached the API", body, w.Body.String())
			}
			t.Logf("mode=%s input=%q rejected=true", mode, body)
			continue
		}
		var got observation
		if err := json.Unmarshal(w.Body.Bytes(), &got); err != nil {
			t.Fatal(err, w.Body.String())
		}
		expected := body
		switch mode {
		case "literalvalid":
			expected = `["ordinary"]`
		case "literalinvalid", "branch":
			expected = "independent"
		case "suffix":
			expected += "!"
		case "unknown":
			expected = strings.TrimSpace(body)
		}
		if got.First != expected || got.Second != "independent" {
			t.Fatalf("input=%q expected=%q got=%+v", body, expected, got)
		}
		t.Logf("mode=%s input=%q first=%q second=%q", mode, body, got.First, got.Second)
	}
}
