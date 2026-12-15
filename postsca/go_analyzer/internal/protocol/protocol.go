// Package protocol defines the independently versioned Python/Go wire contract.
package protocol

import (
	"fmt"
	"go/token"
	"strings"
)

const Version = "1.0.0"

type ProjectRef struct {
	Directory string   `json:"directory"`
	Package   string   `json:"package"`
	Tags      []string `json:"tags"`
}

type Binding struct {
	ID          string `json:"id"`
	ComponentID string `json:"component_id"`
	Module      string `json:"module"`
	Package     string `json:"package"`
	Symbol      string `json:"symbol"`
}

type Condition struct {
	ID      string  `json:"id"`
	Kind    string  `json:"kind"`
	State   string  `json:"state"`
	Binding Binding `json:"binding"`
	// Only the validated v2 projection constructs this selector.
	StringArgument *StringArgument     `json:"-"`
	StringFlow     *StringFlow         `json:"-"`
	Control        *FiniteControl      `json:"-"`
	Property       *PropertyCheck      `json:"-"`
	Environment    *EnvironmentCheck   `json:"-"`
	Sequence       *SequenceCheck      `json:"-"`
	Protection     *ProtectionCheck    `json:"-"`
	Authorization  *AuthorizationCheck `json:"-"`
}

type FiniteControl struct {
	Source        Binding
	Index         int
	Extent, Actor string
	SourceModel   string // Empty for a finite trial; otherwise selects the HTTP input domain.
}

type StringFlow struct {
	Source   Binding
	Index    int
	Relation string
}

type StringArgument struct {
	Index   int
	Literal string
}

type ConditionRequest struct {
	ProtocolVersion string     `json:"protocol_version"`
	RequestID       string     `json:"request_id"`
	ProjectRef      ProjectRef `json:"project_ref"`
	Condition       Condition  `json:"condition"`
}

type Evidence struct {
	File     string `json:"file"`
	Line     int    `json:"line"`
	Column   int    `json:"column"`
	Function string `json:"function"`
	SSA      string `json:"ssa,omitempty"`
	Detail   string `json:"detail"`
	SHA256   string `json:"sha256,omitempty"`
}

type InstanceReceipt struct {
	InstanceRef          string `json:"instance_ref"`
	EnumerationRequestID string `json:"enumeration_request_id"`
	SnapshotID           string `json:"snapshot_id"`
}

type Basis struct {
	CallCoverage    *CallCoverage        `json:"call_coverage,omitempty"`
	Instance        *InstanceReceipt     `json:"instance,omitempty"`
	HTTPCase        *HTTPCaseProof       `json:"http_case,omitempty"`
	ParserClass     *ParserClassProof    `json:"parser_class,omitempty"`
	ClassProperty   *ClassPropertyProof  `json:"class_property,omitempty"`
	HTTPPath        *HTTPPathProof       `json:"http_path,omitempty"`
	Inventory       *ReceiverInventory   `json:"receiver_inventory,omitempty"`
	Code            string               `json:"code"`
	Reason          string               `json:"reason"`
	Evidence        []Evidence           `json:"evidence"`
	Observations    []ObservationRef     `json:"observations,omitempty"`
	BuildParameters []string             `json:"build_parameters,omitempty"`
	Decision        *ObservedDecision    `json:"decision,omitempty"`
	Sequence        *SequenceObservation `json:"sequence,omitempty"`
	Protection      *ProtectionScope     `json:"protection,omitempty"`
}

// ObservationRef identifies a record in the exact context document attached to the check.
type ObservationRef struct {
	SHA256  string `json:"sha256"`
	Pointer string `json:"pointer"`
}

type ConditionResponse struct {
	ProtocolVersion string `json:"protocol_version"`
	RequestID       string `json:"request_id"`
	Status          string `json:"status"`
	Basis           Basis  `json:"basis"`
}

// SymbolSelector constrains binding.symbol, rather than naming a concrete target.
// Omitted Names accepts any supported Go function identifier; a supplied list
// narrows that one capability to exactly the listed names.
type SymbolSelector struct {
	Form  string   `json:"form"`
	Names []string `json:"names,omitempty"`
}

type CapabilityBinding struct {
	Symbol  SymbolSelector `json:"symbol,omitzero"`
	Subject string         `json:"subject,omitempty"`
	At      string         `json:"at,omitempty"`
	Source  string         `json:"source,omitempty"`
	Actor   string         `json:"actor,omitempty"`
}

type Capability struct {
	HandlerID      string            `json:"handler_id"`
	Kind           string            `json:"kind"`
	State          string            `json:"state,omitempty"`
	Feature        string            `json:"feature,omitempty"`
	Operator       string            `json:"operator,omitempty"`
	Interpretation string            `json:"interpretation,omitempty"`
	Operand        string            `json:"operand,omitempty"`
	Relation       string            `json:"relation,omitempty"`
	Extent         string            `json:"extent,omitempty"`
	Binding        CapabilityBinding `json:"binding"`
}

type CapabilitiesRequest struct {
	ProtocolVersion string `json:"protocol_version"`
	RequestID       string `json:"request_id"`
	Query           string `json:"query"`
}

type Diagnostic struct {
	Code    string `json:"code"`
	Message string `json:"message"`
}

type CapabilitiesResponse struct {
	ProtocolVersion string       `json:"protocol_version"`
	RequestID       string       `json:"request_id"`
	Status          string       `json:"status"`
	Capabilities    []Capability `json:"capabilities"`
	Diagnostics     []Diagnostic `json:"diagnostics"`
}

func Result(req ConditionRequest, status, code, reason string, locations ...Evidence) ConditionResponse {
	if locations == nil {
		locations = []Evidence{}
	}
	return ConditionResponse{Version, req.RequestID, status, Basis{Code: code, Reason: reason, Evidence: locations}}
}

func ValidState(state string) bool {
	return state == "present" || state == "reachable" || state == "executed"
}

func ValidateRequest(req ConditionRequest) error {
	if req.ProtocolVersion != Version {
		return fmt.Errorf("unsupported protocol_version %q; expected %s", req.ProtocolVersion, Version)
	}
	fields := []struct{ name, value string }{
		{"request_id", req.RequestID}, {"project_ref.directory", req.ProjectRef.Directory},
		{"project_ref.package", req.ProjectRef.Package}, {"condition.id", req.Condition.ID},
	}
	for _, field := range fields {
		if field.value == "" {
			return fmt.Errorf("%s must be a nonempty string", field.name)
		}
	}
	pattern := req.ProjectRef.Package
	if pattern != "." && !strings.HasPrefix(pattern, "./") {
		return fmt.Errorf("project_ref.package must be . or a ./ path inside the project")
	}
	for _, part := range strings.Split(strings.ReplaceAll(pattern, "\\", "/"), "/") {
		if part == ".." {
			return fmt.Errorf("project_ref.package must stay inside the project")
		}
	}
	if req.ProjectRef.Tags == nil {
		return fmt.Errorf("project_ref.tags must be an array of strings")
	}
	for _, tag := range req.ProjectRef.Tags {
		if tag == "" {
			return fmt.Errorf("project_ref.tags must contain nonempty strings")
		}
	}
	if req.Condition.Kind == "sequence" && req.Condition.Sequence != nil {
		return nil // Both event symbols are carried by the sequence projection.
	}
	if req.Condition.Kind == "environment" && req.Condition.Environment != nil {
		return nil // This check is bound to a context member, without a Go symbol.
	}
	for _, field := range []struct{ name, value string }{
		{"id", req.Condition.Binding.ID}, {"component_id", req.Condition.Binding.ComponentID},
		{"module", req.Condition.Binding.Module}, {"package", req.Condition.Binding.Package}, {"symbol", req.Condition.Binding.Symbol},
	} {
		if field.value == "" {
			return fmt.Errorf("condition.binding.%s must be a nonempty string", field.name)
		}
	}
	if req.Condition.Kind == "data_property" && req.Condition.StringArgument != nil {
		return nil
	}
	if (req.Condition.Kind == "data_property" || req.Condition.Kind == "configuration") && req.Condition.Property != nil {
		if req.Condition.Property.Subject == nil {
			return fmt.Errorf("property requires a subject selector")
		}
		return nil
	}
	if req.Condition.Kind == "data_flow" && req.Condition.StringFlow != nil {
		return nil
	}
	if req.Condition.Kind == "data_control" && req.Condition.Control != nil {
		return nil
	}
	if req.Condition.Kind == "authorization" && req.Condition.Authorization != nil {
		return nil
	}
	if req.Condition.Kind == "protection" && req.Condition.Protection != nil {
		return nil
	}
	if req.Condition.Kind != "operation" {
		return fmt.Errorf("condition.kind must be operation")
	}
	if !ValidState(req.Condition.State) {
		return fmt.Errorf("unsupported condition.state %q", req.Condition.State)
	}
	return nil
}

func GoFunctionIdentifier(symbol string) bool {
	return symbol != "_" && token.IsIdentifier(symbol)
}

// GoSymbolForm uses the declaration receiver, including its pointer marker.
func GoSymbolForm(name string) string {
	if GoFunctionIdentifier(name) {
		return "go_function"
	}
	receiver, method, ok := strings.Cut(name, ").")
	if !ok || !strings.HasPrefix(receiver, "(") || !GoFunctionIdentifier(method) {
		return ""
	}
	receiver = receiver[1:]
	form := "go_value_method"
	if strings.HasPrefix(receiver, "*") {
		form = "go_pointer_method"
		receiver = receiver[1:]
	}
	if !GoFunctionIdentifier(receiver) {
		return ""
	}
	return form
}

func ValidateCapability(capability Capability) error {
	if capability.HandlerID == "data_property.parser_class" {
		return validateParserCapability(capability)
	}
	if capability.Kind == "data_property" && capability.Interpretation == "feasible" {
		return validateShapeCapability(capability)
	}
	if capability.HandlerID == "configuration.receiver_inventory" {
		return validateInventoryCapability(capability)
	}
	if capability.Kind == "sequence" {
		return validateSequenceCapability(capability)
	}
	if capability.Kind == "protection" {
		return ValidateProtectionCapability(capability)
	}
	if capability.Kind == "authorization" {
		return validateAuthorizationCapability(capability)
	}
	if capability.Kind == "environment" {
		return ValidateEnvironmentCapability(capability)
	}
	if capability.Binding.Subject == "projected_argument" || capability.Binding.Subject == "projected_receiver" {
		return validatePropertyCapability(capability)
	}
	if capability.Kind == "data_control" {
		if capability.Binding.Source == "http_request_body" || capability.Binding.Source == "http_request_input" {
			if capability.HandlerID == "" || (capability.Extent != "influence" && capability.Extent != "choose") ||
				capability.Binding.Actor != "actor.untrusted" || capability.Binding.Subject != "argument" || capability.Binding.At != "same_operation" ||
				(capability.Binding.Symbol.Form != "go_function" && capability.Binding.Symbol.Form != "go_value_method" && capability.Binding.Symbol.Form != "go_pointer_method") || capability.Binding.Symbol.Names != nil || capability.Relation != "" ||
				capability.Feature != "" || capability.Operator != "" || capability.State != "" || capability.Interpretation != "" || capability.Operand != "" {
				return fmt.Errorf("unsupported HTTP argument data_control capability")
			}
			return nil
		}
		if capability.HandlerID == "" || (capability.Extent != "influence" && capability.Extent != "choose") ||
			capability.Binding.Source != "trial_driver_result_0" || capability.Binding.Actor != "actor.untrusted" ||
			capability.Binding.Subject != "argument" || capability.Binding.At != "same_operation" ||
			capability.Binding.Symbol.Form != "go_function" || capability.Binding.Symbol.Names != nil || capability.Relation != "" ||
			capability.Feature != "" || capability.Operator != "" || capability.State != "" || capability.Interpretation != "" || capability.Operand != "" {
			return fmt.Errorf("unsupported finite trial data_control capability")
		}
		return nil
	}
	if capability.Extent != "" || capability.Binding.Actor != "" {
		return fmt.Errorf("unexpected finite trial parameters")
	}
	if capability.Kind == "data_flow" {
		if capability.HandlerID == "" || (capability.Relation != "derived_from" && capability.Relation != "content_preserved") ||
			capability.Binding.Source != "local_function_result_0" || capability.Binding.Subject != "argument" ||
			capability.Binding.At != "same_operation" || capability.Binding.Symbol.Form != "go_function" || capability.Binding.Symbol.Names != nil ||
			capability.Feature != "" || capability.Operator != "" || capability.State != "" || capability.Interpretation != "" || capability.Operand != "" {
			return fmt.Errorf("unsupported local data_flow capability")
		}
		return nil
	}
	if capability.Relation != "" || capability.Binding.Source != "" {
		return fmt.Errorf("unexpected data_flow parameters")
	}
	if capability.Kind == "data_property" {
		if capability.HandlerID == "" || capability.Feature != "value.string" ||
			capability.Operator != "eq" || capability.Interpretation != "actual" || capability.Operand != "string_literal" ||
			capability.Binding.Subject != "argument" || capability.Binding.At != "same_operation" ||
			capability.State != "" || capability.Binding.Symbol.Form != "go_function" || capability.Binding.Symbol.Names != nil {
			return fmt.Errorf("unsupported data_property capability")
		}
		return nil
	}
	if capability.Feature != "" || capability.Operator != "" || capability.Operand != "" ||
		capability.Interpretation != "" || capability.Binding.Subject != "" || capability.Binding.At != "" {
		return fmt.Errorf("unexpected data_property parameters on operation capability")
	}
	if capability.HandlerID == "" || capability.Kind != "operation" || !ValidState(capability.State) {
		return fmt.Errorf("capability requires handler_id and a contract 1.0.0 operation/state")
	}
	selector := capability.Binding.Symbol
	if selector.Form != "go_function" && selector.Form != "go_value_method" && selector.Form != "go_pointer_method" {
		return fmt.Errorf("unsupported binding.symbol.form %q", selector.Form)
	}
	if selector.Names != nil && len(selector.Names) == 0 {
		return fmt.Errorf("binding.symbol.names must be omitted or contain at least one function")
	}
	seen := map[string]bool{}
	for _, name := range selector.Names {
		if GoSymbolForm(name) != selector.Form || seen[name] {
			return fmt.Errorf("binding.symbol.names contains an invalid or duplicate function %q", name)
		}
		seen[name] = true
	}
	return nil
}

// Matches never combines independent dimensions from different capabilities.
func (capability Capability) Matches(condition Condition) bool {
	if ValidateCapability(capability) != nil || capability.Kind != condition.Kind || capability.State != condition.State {
		return false
	}
	if condition.Kind == "environment" {
		return condition.Environment != nil && condition.Environment.Matches(capability)
	}
	if capability.HandlerID == "configuration.receiver_inventory" {
		p, b := condition.Property, condition.Binding
		return b.Module == PolicyModule && b.Package == PolicyModule && b.Symbol == capability.Binding.Symbol.Names[0] &&
			p != nil && p.Subject != nil && p.Subject.Kind == "receiver" && p.Feature == capability.Feature &&
			p.Operator == capability.Operator && p.Expected == nil && p.Interpretation == ""
	}
	if condition.Kind == "sequence" {
		return condition.Sequence != nil && condition.Sequence.Matches(capability)
	}
	if condition.Kind == "protection" {
		return MatchesProtectionCapability(capability, condition)
	}
	selector := capability.Binding.Symbol
	if GoSymbolForm(condition.Binding.Symbol) != selector.Form {
		return false
	}
	if condition.Kind == "authorization" {
		return matchesAuthorizationCapability(capability, condition)
	}
	if condition.Kind == "data_property" || condition.Kind == "configuration" {
		if capability.HandlerID == "data_property.parser_class" {
			return MatchesParserClass(condition)
		}
		if p := condition.Property; p != nil {
			if capability.Interpretation == "feasible" {
				return p.Subject != nil && p.Subject.Kind == "argument" && p.Expected == nil &&
					p.Feature == capability.Feature && p.Operator == capability.Operator && p.Interpretation == "feasible" &&
					p.Literal == "json.array_of_strings"
			}
			return capability.Binding.Subject == propertyRoot(condition.Kind) && capability.Feature == p.Feature &&
				capability.Operator == p.Operator && capability.Interpretation == p.Interpretation && capability.Operand == p.operand()
		}
		return condition.StringArgument != nil && capability.Operand == "string_literal"
	}
	if condition.Kind == "data_flow" && (condition.StringFlow == nil || condition.StringFlow.Relation != capability.Relation ||
		GoSymbolForm(condition.StringFlow.Source.Symbol) != "go_function") {
		return false
	}
	if condition.Kind == "data_control" {
		if condition.Control == nil || condition.Control.Extent != capability.Extent || condition.Control.Actor != capability.Binding.Actor {
			return false
		}
		if condition.Control.SourceModel == "http_request_body" || condition.Control.SourceModel == "http_request_input" {
			if capability.Binding.Source != condition.Control.SourceModel {
				return false
			}
		} else if capability.Binding.Source != "trial_driver_result_0" || GoSymbolForm(condition.Control.Source.Symbol) != "go_function" {
			return false
		}
	}
	if selector.Names == nil {
		return true
	}
	for _, name := range selector.Names {
		if name == condition.Binding.Symbol {
			return true
		}
	}
	return false
}

func CloneCapability(capability Capability) Capability {
	if capability.Binding.Symbol.Names != nil {
		capability.Binding.Symbol.Names = append([]string{}, capability.Binding.Symbol.Names...)
	}
	return capability
}
