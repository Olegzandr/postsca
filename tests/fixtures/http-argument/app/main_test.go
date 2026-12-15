package main

import (
	"bytes"
	"encoding/json"
	"net/http/httptest"
	"testing"
)

func TestOrdinaryBodyBytes(t *testing.T) {
	for _, body := range [][]byte{[]byte("left"), []byte("right"), []byte("ё"), {0xff, 0, 0x80}} {
		r := httptest.NewRequest("POST", "/", bytes.NewReader(body))
		w := httptest.NewRecorder()
		newHandler().ServeHTTP(w, r)
		var got observation
		if err := json.Unmarshal(w.Body.Bytes(), &got); err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(got.First, body) || string(got.Second) != "fixed" {
			t.Fatalf("got %x / %x, body %x", got.First, got.Second, body)
		}
		t.Logf("body=%x first=%x second=%x", body, got.First, got.Second)
	}
}
