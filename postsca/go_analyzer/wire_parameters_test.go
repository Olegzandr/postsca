package main

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestWireParameterEditsBeforeDispatch(t *testing.T) {
	data, err := os.ReadFile(filepath.Join("..", "..", "tests", "fixtures", "wire-parameter-edits.json"))
	if err != nil {
		t.Fatal(err)
	}
	var edits []struct {
		Form    string
		Field   []string
		Value   any
		Pointer string
	}
	if err := json.Unmarshal(data, &edits); err != nil {
		t.Fatal(err)
	}
	for _, edit := range edits {
		t.Run(edit.Form, func(t *testing.T) {
			request, schemas := readWireFixture(t, edit.Form)
			params := wireMap(wireMap(request["condition"])["parameters"])
			for _, key := range edit.Field[:len(edit.Field)-1] {
				params = wireMap(params[key])
			}
			params[edit.Field[len(edit.Field)-1]] = edit.Value
			response, code := invokeWireFixture(t, request, schemas)
			basis := wireMap(response["basis"])
			if code != 2 || response["status"] != "ERROR" || basis["code"] != "invalid_request" ||
				!strings.Contains(wireText(basis["reason"]), "/condition"+edit.Pointer) {
				t.Fatalf("unexpected response with exit code %d: %+v", code, response)
			}
		})
	}
}
