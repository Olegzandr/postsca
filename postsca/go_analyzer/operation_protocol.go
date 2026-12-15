package main

import (
	"context"
	"encoding/json"
	"fmt"
	"io"

	"example.org/postsca-go-analyzer/internal/handlers"
	"example.org/postsca-go-analyzer/internal/program"
	"example.org/postsca-go-analyzer/internal/protocol"
)

// Keep the existing operation entry point and test names while the wire types
// and collector are shared through the protocol and Handler interfaces.
const operationProtocolVersion = protocol.Version

type OperationProjectRef = protocol.ProjectRef
type OperationBinding = protocol.Binding
type OperationCondition = protocol.Condition
type OperationRequest = protocol.ConditionRequest
type OperationBasis = protocol.Basis
type OperationResponse = protocol.ConditionResponse

func validateOperationRequest(req OperationRequest) error { return protocol.ValidateRequest(req) }

func decodeOne(input io.Reader, target any) error {
	decoder := json.NewDecoder(input)
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(target); err != nil {
		return err
	}
	var extra any
	if trailing := decoder.Decode(&extra); trailing != io.EOF {
		return fmt.Errorf("expected exactly one request JSON object")
	}
	return nil
}

func runOperationProtocol(input io.Reader, output io.Writer) int {
	var req OperationRequest
	var result OperationResponse
	if err := decodeOne(input, &req); err != nil {
		result = protocol.Result(req, "ERROR", "invalid_request", err.Error())
	} else {
		result = checkOperation(req)
	}
	if err := json.NewEncoder(output).Encode(result); err != nil {
		return 2
	}
	if result.Status == "ERROR" {
		return 2
	}
	return 0
}

func checkOperation(req OperationRequest) OperationResponse {
	if err := protocol.ValidateRequest(req); err != nil {
		return protocol.Result(req, "ERROR", "invalid_request", err.Error())
	}
	if protocol.GoSymbolForm(req.Condition.Binding.Symbol) != "go_function" {
		return protocol.Result(req, "UNKNOWN", "unsupported", "The 1.0.0 selector supports package functions")
	}
	return checkTypedOperation(req)
}

func checkTypedOperation(req OperationRequest) OperationResponse {
	return handlers.DefaultRegistry().Check(context.Background(), program.NewSession(req.ProjectRef), req)
}

func runCapabilitiesProtocol(input io.Reader, output io.Writer) int {
	var req protocol.CapabilitiesRequest
	err := decodeOne(input, &req)
	if err == nil && (req.ProtocolVersion != protocol.Version || req.RequestID == "" || req.Query != "capabilities") {
		err = fmt.Errorf("expected protocol_version %s, a nonempty request_id and query capabilities", protocol.Version)
	}
	result := protocol.CapabilitiesResponse{ProtocolVersion: protocol.Version, RequestID: req.RequestID,
		Status: "OK", Capabilities: []protocol.Capability{}, Diagnostics: []protocol.Diagnostic{}}
	if err != nil {
		result.Status = "ERROR"
		result.Diagnostics = append(result.Diagnostics, protocol.Diagnostic{Code: "invalid_request", Message: err.Error()})
	} else {
		// Only these descriptors are representable by the published 1.0.0 schema.
		for _, capability := range handlers.DefaultRegistry().Capabilities() {
			if capability.Kind == "operation" && capability.Binding.Symbol.Form == "go_function" {
				result.Capabilities = append(result.Capabilities, capability)
			}
		}
	}
	if err := json.NewEncoder(output).Encode(result); err != nil {
		return 2
	}
	if result.Status == "ERROR" {
		return 2
	}
	return 0
}
