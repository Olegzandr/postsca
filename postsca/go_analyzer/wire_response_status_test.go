package main

import (
	"encoding/json"
	"strings"
	"testing"
)

func TestWireUnsupportedResponseStatus(t *testing.T) {
	request, root := readWireFixture(t, "joint_feasibility")
	response, exit := invokeWireFixture(t, request, root)
	if exit != 0 || response["status"] != "UNKNOWN" || wireMap(response["basis"])["code"] != "unsupported" {
		t.Fatalf("unexpected joint response (exit %d): %+v", exit, response)
	}
	contract, err := readContract(root)
	if err != nil {
		t.Fatal(err)
	}
	for _, status := range []string{"UNKNOWN", "FALSE", "TRUE", "ERROR"} {
		t.Run(status, func(t *testing.T) {
			response["status"] = status
			err := contract.response.Validate(response)
			raw, marshalErr := json.Marshal(response)
			if marshalErr != nil {
				t.Fatal(marshalErr)
			}
			t.Logf("response=%s validation=%v", raw, err)
			if status == "UNKNOWN" {
				if err != nil {
					t.Fatal(err)
				}
			} else if err == nil || !strings.Contains(err.Error(), "/status") {
				t.Fatalf("expected a diagnostic at /status, got %v", err)
			}
		})
	}
}
