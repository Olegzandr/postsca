package handlers

import (
	"context"
	"fmt"
	"go/ast"
	"go/constant"
	"go/token"
	"go/types"
	"maps"
	"slices"
	"strings"

	"example.org/postsca-go-analyzer/internal/policyconfig"
	"example.org/postsca-go-analyzer/internal/program"
	"example.org/postsca-go-analyzer/internal/protocol"
	"example.org/postsca-go-analyzer/internal/values"
	"golang.org/x/tools/go/packages"
)

type ReceiverInventory struct{ LegacyOnly bool }

func (h ReceiverInventory) Capabilities() []protocol.Capability {
	return protocol.InventoryCapabilities(h.LegacyOnly)
}

func (ReceiverInventory) Check(ctx context.Context, s *program.Session, req protocol.ConditionRequest) protocol.ConditionResponse {
	var evidence []protocol.Evidence
	unknown := func(reason string) protocol.ConditionResponse {
		return protocol.Result(req, "UNKNOWN", "receiver_inventory_unresolved", reason, evidence...)
	}
	roots, pkgs, err := s.Load(ctx)
	if err != nil {
		return protocol.Result(req, "ERROR", "snapshot_unavailable", err.Error())
	}
	b := req.Condition.Binding
	sym := resolveOperationSymbol(pkgs[b.Package], b)
	if sym.fn == nil || sym.specialized || sym.openAlias {
		return unknown("Unresolved modeled receiver method")
	}
	owner, why := sym.declaringPackage(pkgs, b.Module)
	if why != "" {
		return unknown(why)
	}
	baseline := policyconfig.For(s, []*packages.Package{owner})
	if !baseline.OK {
		return unknown(baseline.Reason)
	}
	factory, _ := owner.Types.Scope().Lookup(policyconfig.Factory).(*types.Func)
	obj, _, _ := types.LookupFieldOrMethod(sym.fn.Signature().Recv().Type(), true, owner.Types, policyconfig.Setter)
	setter, _ := obj.(*types.Func)
	if factory == nil || setter == nil {
		return unknown("Audited constructor or mutator declaration is missing")
	}
	var survey callSurvey
	whole := s.CallCoverage && s.HTTPInstance == nil && executableRoot(roots)
	var coverageGap string
	if whole {
		survey = surveyCalls(ctx, s, pkgs, sym.fn.Origin(), true)
		if survey.gap != "" {
			coverageGap, whole = survey.gap, false
			survey = callSurvey{}
		}
	}
	if !whole {
		if caller, call, ok := uniquePropertyCall(roots, sym.fn.Origin()); ok {
			survey.calls = []coveredCall{{caller, call}}
		}
	}
	if len(survey.calls) == 0 {
		if coverageGap != "" {
			return unknown(coverageGap)
		}
		return unknown("There is no direct use at which to evaluate this receiver property")
	}
	accounted := map[*ast.Ident]bool{}
	var sites []protocol.ReceiverInventory
	var holds bool
	var firstLocation string
	var unresolved string
	for _, use := range survey.calls {
		if use.caller.fn == nil {
			unresolved = "The receiver originates in a package initializer at " + use.caller.pkg.Fset.PositionFor(use.call.Pos(), false).String()
			if s.SearchRepositorySettings {
				continue
			}
			return unknown(unresolved)
		}
		inventory, yes, err := inventoryAt(s, req, use, baseline, factory, setter, &evidence, accounted)
		if err != nil {
			unresolved = fmt.Sprintf("%s: %v", use.caller.pkg.Fset.PositionFor(use.call.Pos(), false), err)
			if s.SearchRepositorySettings {
				continue
			}
			return unknown(unresolved)
		}
		location := use.caller.pkg.Fset.PositionFor(use.call.Pos(), false).String()
		evidence[inventory.Site].Detail += fmt.Sprintf("; %s at this use = %t", req.Condition.Property.Operator, yes)
		if len(sites) == 0 {
			holds, firstLocation = yes, location
		} else if s.SearchRepositorySettings && !slices.Equal(sites[0].Elements, inventory.Elements) {
			return protocol.Result(req, "UNKNOWN", "configuration_state_conflict",
				fmt.Sprintf("Configuration differs across applicable calls: %s and %s", firstLocation, location), evidence...)
		} else if holds != yes {
			return unknown(fmt.Sprintf("Configuration differs across applicable calls: %s = %t, %s = %t. Which call satisfies the remaining scenario conditions is unresolved.", firstLocation, holds, location, yes))
		}
		sites = append(sites, inventory)
	}
	if unresolved != "" {
		return unknown(unresolved)
	}
	survey.accountOtherPolicies(accounted, setter)
	if why := survey.unaccountedMember(accounted); why != "" {
		if len(sites) != 1 {
			return unknown(why)
		}
		coverageGap, whole = why, false
	}
	evidence = append(evidence, baseline.Evidence...)
	status := "FALSE"
	if holds {
		status = "TRUE"
	}
	reply := protocol.Result(req, status, "receiver_inventory_all_"+strings.ToLower(status),
		fmt.Sprintf("All %d applicable calls have been checked. The configuration is %s in every receiver state at each call.", len(sites), status), evidence...)
	if len(sites) == 1 {
		reply = singleInventoryResult(req, status, sites[0], evidence)
	}
	if whole {
		reply.Basis.CallCoverage = survey.receipt(b, &reply.Basis.Evidence, sites)
		reply.Basis.Reason += fmt.Sprintf(". Checked %d applicable call(s) in the selected build, including all their receiver states.", len(sites))
	} else if coverageGap != "" {
		reply.Basis.Reason += "; incomplete call coverage: " + coverageGap
	} else if s.CallCoverage && !executableRoot(roots) {
		reply.Basis.Reason += "; selecting a library alone leaves its callers outside the checked build"
	}
	return reply
}

func singleInventoryResult(req protocol.ConditionRequest, status string, inventory protocol.ReceiverInventory, evidence []protocol.Evidence) protocol.ConditionResponse {
	reason := fmt.Sprintf("Audited %s receiver %s at its selected use: %s is %s for the effective set of %d elements",
		inventory.Model, inventory.Receiver, req.Condition.Property.Operator, status, len(inventory.Elements))
	reply := protocol.Result(req, status, "receiver_inventory_known", reason, evidence...)
	reply.Basis.Inventory = &inventory
	return reply
}

func inventoryAt(s *program.Session, req protocol.ConditionRequest, use coveredCall, baseline policyconfig.Baseline, factory, setter *types.Func, evidence *[]protocol.Evidence, accounted map[*ast.Ident]bool) (inventory protocol.ReceiverInventory, yes bool, err error) {
	caller, call := use.caller, use.call
	add := func(pos token.Pos, detail string) error {
		ev, err := s.Evidence(caller.pkg.Fset, pos, detail)
		if err == nil {
			ev.Function = caller.fn.FullName()
			*evidence = append(*evidence, ev)
		}
		return err
	}
	site := len(*evidence)
	if err := add(call.Lparen, "Typed configuration use; scope is conditional on reaching this call"); err != nil {
		return inventory, false, err
	}
	setup, err := capturedReceiver(caller, call, factory, setter)
	if err != nil {
		return inventory, false, err
	}
	if err := add(setup.origin.Lparen, "Allocation site of the selected receiver using the audited factory"); err != nil {
		return inventory, false, err
	}
	accounted[calleeIdent(call.Fun)] = true
	accounted[calleeIdent(setup.origin.Fun)] = true
	for _, id := range setup.readers {
		accounted[id] = true
	}
	inventory = protocol.ReceiverInventory{Model: protocol.PolicyModel, Module: req.Condition.Binding.Module, Version: policyconfig.Version, Symbol: req.Condition.Binding.Symbol,
		Receiver: setup.variable.Name(), Site: site, Origin: site + 1, Mutations: []int{}}
	if setup.capture != nil {
		if err := add(setup.capture.Type.Func, "Closure captures the same unreassigned lexical receiver"); err != nil {
			return inventory, false, err
		}
	}
	elements := maps.Clone(baseline.Elements)
	for _, update := range setup.updates {
		accounted[calleeIdent(update.Fun)] = true
		inventory.Mutations = append(inventory.Mutations, len(*evidence))
		if err := add(update.Lparen, "Unconditional additive update on this receiver"); err != nil {
			return inventory, false, err
		}
		for _, arg := range update.Args {
			v := caller.pkg.TypesInfo.Types[arg].Value
			if v == nil || v.Kind() != constant.String {
				return inventory, false, fmt.Errorf("an additive configuration argument is not a compile-time string")
			}
			elements[strings.ToLower(constant.StringVal(v))] = true
		}
	}
	inventory.Elements = slices.Sorted(maps.Keys(elements))
	actual := values.Value{Kind: "set"}
	for _, name := range inventory.Elements {
		actual.Items = append(actual.Items, values.Value{Kind: "string", String: name})
	}
	check := req.Condition.Property
	yes, err = values.CompareLiteral("value.string_set", check.Operator, actual, check.Literal)
	return inventory, yes, err
}
