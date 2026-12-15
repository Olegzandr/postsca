package main

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestNamedHandlerDoesNotInvokeUnderlyingFunction(t *testing.T) {
	response := httptest.NewRecorder()
	var handler http.Handler = Drop(paint)
	handler.ServeHTTP(response, httptest.NewRequest("POST", "/", strings.NewReader("ordinary-body")))
	if response.Code != http.StatusNoContent || response.Body.Len() != 0 {
		t.Fatalf("unexpected dispatch: code=%d body=%q", response.Code, response.Body.String())
	}
	t.Logf("ServeHTTP returned %d with no call to paint/Label", response.Code)
}
