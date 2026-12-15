package main

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestDecisionNumbersFromJSON(t *testing.T) {
	cases := []struct {
		file    string
		overlap bool
	}{
		{"large-integer", true}, {"distinct-fractions", false},
		{"exponent", true}, {"boolean", false}, {"string", false},
	}
	for _, tc := range cases {
		t.Run(tc.file, func(t *testing.T) {
			raw, err := os.ReadFile(filepath.Join("..", "..", "tests", "fixtures", "decision-numbers", tc.file+".json"))
			if err != nil {
				t.Fatal(err)
			}
			// Preserve each list's original JSON digits through stdin assembly.
			var lists struct{ Allowed, Denied json.RawMessage }
			if err = json.Unmarshal(raw, &lists); err != nil {
				t.Fatal(err)
			}
			request, schemas := readWireFixture(t, "authorization")
			params := wireMap(wireMap(request["condition"])["parameters"])
			decision := wireMap(params["decision_source"])
			decision["allowed"], decision["denied"] = lists.Allowed, lists.Denied
			response, exit := invokeWireFixture(t, request, schemas)
			basis := wireMap(response["basis"])
			if tc.overlap {
				if exit != 2 || response["status"] != "ERROR" || basis["code"] != "invalid_request" ||
					!strings.Contains(wireText(basis["reason"]), "/condition/parameters/decision_source/denied/0") {
					t.Fatalf("expected a refusal on denied[0], got %d %+v", exit, response)
				}
			} else if exit != 0 || response["status"] != "UNKNOWN" || basis["code"] != "unsupported" {
				t.Fatalf("expected a valid unsupported condition, got %d %+v", exit, response)
			}
		})
	}
}

func TestDecisionNumberKeyWithLargeExponent(t *testing.T) {
	for _, pair := range [][2]json.Number{
		{"1e1000002", "10e1000001"}, {"-10e-1000002", "-0.1e-1000000"},
		{"0e-9999999999999999999", "-0.0000"},
	} {
		if wireScalarKey(pair[0]) != wireScalarKey(pair[1]) {
			t.Fatal("equal finite decision numbers were given different keys", pair)
		}
	}
}

func TestDecisionNumberSchemaUniqueness(t *testing.T) {
	for _, test := range []struct {
		name, allowed, denied string
		rejected              bool
	}{
		{"overlap", "[1e1000002]", "[10e1000001]", true},
		{"duplicate", "[1e1000002,10e1000001]", "[0]", true},
		{"distinct", "[1e1000002,2e1000002,true,1,\"1\"]", "[null]", false},
	} {
		t.Run(test.name, func(t *testing.T) {
			request, schemas := readWireFixture(t, "authorization")
			params := wireMap(wireMap(request["condition"])["parameters"])
			source := wireMap(params["decision_source"])
			source["allowed"], source["denied"] = json.RawMessage(test.allowed), json.RawMessage(test.denied)
			response, exit := invokeWireFixture(t, request, schemas)
			basis := wireMap(response["basis"])
			if !test.rejected {
				if exit != 0 || response["status"] != "UNKNOWN" || basis["code"] != "unsupported" {
					t.Fatal(exit, response)
				}
			} else if exit != 2 || response["status"] != "ERROR" || basis["code"] != "invalid_request" {
				t.Fatal(exit, response)
			}
			if test.name == "overlap" && !strings.Contains(wireText(basis["reason"]), "/decision_source/denied/0") {
				t.Fatal(basis)
			}
		})
	}
}
