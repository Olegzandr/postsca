// Package handlers registers concrete condition capabilities and their collectors.
package handlers

import (
	"context"
	"fmt"
	"reflect"

	"example.org/postsca-go-analyzer/internal/program"
	"example.org/postsca-go-analyzer/internal/protocol"
)

type Handler interface {
	Capabilities() []protocol.Capability
	Check(context.Context, *program.Session, protocol.ConditionRequest) protocol.ConditionResponse
}

type registration struct {
	handler      Handler
	capabilities []protocol.Capability
}

type Registry struct {
	registered []registration
}

func NewRegistry(handlers ...Handler) (*Registry, error) {
	registry := &Registry{}
	owners := map[string]int{}
	for index, handler := range handlers {
		if handler == nil {
			return nil, fmt.Errorf("nil handler")
		}
		caps := handler.Capabilities()
		if len(caps) == 0 {
			return nil, fmt.Errorf("handler has no capabilities")
		}
		entry := registration{handler: handler}
		for _, capability := range caps {
			if err := protocol.ValidateCapability(capability); err != nil {
				return nil, err
			}
			if capability.HandlerID != caps[0].HandlerID {
				return nil, fmt.Errorf("one handler must expose one stable handler_id")
			}
			for _, previous := range entry.capabilities {
				if reflect.DeepEqual(previous, capability) {
					return nil, fmt.Errorf("duplicate capability for handler %q", capability.HandlerID)
				}
			}
			if owner, found := owners[capability.HandlerID]; found && owner != index {
				return nil, fmt.Errorf("handler_id %q belongs to multiple handlers", capability.HandlerID)
			}
			owners[capability.HandlerID] = index
			entry.capabilities = append(entry.capabilities, protocol.CloneCapability(capability))
		}
		registry.registered = append(registry.registered, entry)
	}
	return registry, nil
}

func DefaultRegistry() *Registry {
	return mustRegister(OperationPresent{}, StringArgumentEqual{})
}

// SessionRegistry exposes additional checks over the open v2 build snapshot.
func SessionRegistry() *Registry {
	return RegistryForSession(false)
}

func RegistryForSession(recordedChecks bool) *Registry {
	return SessionWithInventory(recordedChecks, false)
}

func SessionWithInventory(recordedChecks, inventory bool) *Registry {
	return SessionWithHTTP(recordedChecks, inventory, false)
}

func SessionWithHTTP(recordedChecks, inventory, httpPaths bool) *Registry {
	return SessionWithShapes(recordedChecks, inventory, httpPaths, false)
}

func SessionWithShapes(recordedChecks, inventory, httpPaths, shapes bool) *Registry {
	return SessionWithParserClasses(recordedChecks, inventory, httpPaths, shapes, false)
}

func SessionWithParserClasses(recordedChecks, inventory, httpPaths, shapes, parserClasses bool) *Registry {
	return SessionWithReaderProtocol(recordedChecks, inventory, httpPaths, shapes, parserClasses, false)
}

func SessionWithReaderProtocol(recordedChecks, inventory, httpPaths, shapes, parserClasses, legacyReaders bool) *Registry {
	collectors := []Handler{OperationPresent{}, StringArgumentEqual{localValues: true}, OperationReachable{}, OperationExecuted{},
		LocalStringFlow{}, FiniteTrials{}, ValueProperty{Shapes: shapes}, ObjectConfiguration{}, Environment{}, ObservedAuthorization{}}
	if httpPaths {
		collectors = append(collectors, HTTPArgumentControl{})
	}
	if parserClasses {
		collectors = append(collectors, ParserClass{})
	}
	if recordedChecks {
		collectors = append(collectors, EventSequence{}, ObservedProtection{})
	}
	if inventory {
		collectors = append(collectors, ReceiverInventory{LegacyOnly: legacyReaders})
	}
	return mustRegister(collectors...)
}

func mustRegister(implemented ...Handler) *Registry {
	registry, err := NewRegistry(implemented...)
	if err != nil {
		panic(err) // registration is static and covered by tests
	}
	return registry
}

func (registry *Registry) Capabilities() []protocol.Capability {
	result := []protocol.Capability{}
	for _, entry := range registry.registered {
		for _, capability := range entry.capabilities {
			result = append(result, protocol.CloneCapability(capability))
		}
	}
	return result
}

func (registry *Registry) Check(ctx context.Context, session *program.Session, req protocol.ConditionRequest) (result protocol.ConditionResponse) {
	defer func() {
		if recovered := recover(); recovered != nil {
			result = protocol.Result(req, "ERROR", "handler_error", fmt.Sprint(recovered))
		}
	}()
	if err := protocol.ValidateRequest(req); err != nil {
		return protocol.Result(req, "ERROR", "invalid_request", err.Error())
	}
	var selected Handler
	for _, entry := range registry.registered {
		matches := false
		for _, capability := range entry.capabilities {
			if capability.Matches(req.Condition) {
				matches = true
				break
			}
		}
		if matches {
			if selected != nil {
				return protocol.Result(req, "ERROR", "ambiguous_handler", "More than one registered handler supports this complete condition combination")
			}
			selected = entry.handler
		}
	}
	if selected == nil {
		return protocol.Result(req, "UNKNOWN", "unsupported", "No registered handler supports this complete condition combination")
	}
	if err := ctx.Err(); err != nil {
		return protocol.Result(req, "ERROR", "cancelled", err.Error())
	}
	if !session.Matches(req.ProjectRef) {
		return protocol.Result(req, "ERROR", "invalid_session", "The program session must match request.project_ref")
	}
	return selected.Check(ctx, session, req)
}
