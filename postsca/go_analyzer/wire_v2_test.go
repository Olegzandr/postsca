package main

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
)

func readWireFixture(t *testing.T, name string) (map[string]any, string) {
	t.Helper()
	project, err := filepath.Abs(filepath.Join("..", ".."))
	if err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(filepath.Join(project, "tests", "fixtures", "analysis-v2", name+".json"))
	if err != nil {
		t.Fatal(err)
	}
	var request map[string]any
	if err := json.Unmarshal(data, &request); err != nil {
		t.Fatal(err)
	}
	ref := request["project_ref"].(map[string]any)
	ref["directory"] = filepath.Join(project, filepath.FromSlash(ref["directory"].(string)))
	return request, filepath.Join(project, "postsca", "schemas")
}

func invokeWireFixture(t *testing.T, request map[string]any, schemaRoot string) (map[string]any, int) {
	t.Helper()
	data, err := json.Marshal(request)
	if err != nil {
		t.Fatal(err)
	}
	var out bytes.Buffer
	exit := runCheckProtocol(bytes.NewReader(data), &out, schemaRoot)
	var response map[string]any
	if err := json.Unmarshal(out.Bytes(), &response); err != nil {
		t.Fatalf("invalid response: %s: %v", &out, err)
	}
	return response, exit
}

func TestWireV2TenSharedRequests(t *testing.T) {
	for _, name := range []string{"operation", "data_flow", "data_control", "data_property", "configuration",
		"environment", "authorization", "sequence", "protection", "joint_feasibility"} {
		t.Run(name, func(t *testing.T) {
			request, schemas := readWireFixture(t, name)
			response, exit := invokeWireFixture(t, request, schemas)
			status, code := "UNKNOWN", "unsupported"
			if name == "operation" {
				status, code = "TRUE", "typed_call_present"
			}
			if exit != 0 || response["status"] != status || response["basis"].(map[string]any)["code"] != code {
				t.Fatalf("unexpected exit %d / response %+v", exit, response)
			}
			if err := correlateWireResponse(response, request); err != nil {
				t.Fatal(err)
			}
			for _, key := range []string{"snapshot_id", "request_id"} {
				original := response[key]
				response[key] = "foreign"
				if correlateWireResponse(response, request) == nil {
					t.Fatalf("other %s was accepted", key)
				}
				response[key] = original
			}
		})
	}
}

func TestWireV2InvalidInputsFailBeforeDispatch(t *testing.T) {
	request, schemas := readWireFixture(t, "environment")
	request["external_refs"].([]any)[0].(map[string]any)["snapshot_id"] = "foreign"
	response, exit := invokeWireFixture(t, request, schemas)
	if exit != 2 || response["status"] != "ERROR" {
		t.Fatalf("cross-snapshot input got %+v", response)
	}
	request, schemas = readWireFixture(t, "joint_feasibility")
	request["constraints"].([]any)[1].(map[string]any)["before"] = "absent-case"
	response, exit = invokeWireFixture(t, request, schemas)
	if exit != 2 || response["status"] != "ERROR" {
		t.Fatalf("dangling case got %+v", response)
	}
}
