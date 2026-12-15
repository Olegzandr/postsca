package main

import (
	"slices"

	"example.org/postsca-go-analyzer/internal/protocol"
)

func projectAuthorization(p wireObject, bindings map[string]wireObject) (*protocol.AuthorizationCheck, bool) {
	selectBinding := func(id any) wireObject { return wireMap(bindings[wireText(id)]["selector"]) }
	src := wireMap(p["decision_source"])
	at := p["at"]
	result, role, resource := selectBinding(src["result"]), selectBinding(p["principal"]), selectBinding(p["resource"])
	if src["operation"] != at || result["kind"] != "result" || result["of"] != at ||
		role["kind"] != "role" || role["role"] != "actor.untrusted" ||
		resource["kind"] != "related" || resource["relation"] != "http.credential_resource" {
		return nil, false
	}
	var path []string
	member := selectBinding(resource["of"])
	for member["kind"] == "member" {
		for _, key := range slices.Backward(wireItems(member["path"])) {
			path = append(path, wireText(key))
		}
		member = selectBinding(member["of"])
	}
	if len(path) == 0 || member["kind"] != "root_context" || member["name"] != "runtime" {
		return nil, false
	}
	slices.Reverse(path)
	return &protocol.AuthorizationCheck{
		ScopePath: path, Principal: argumentIndex(src["principal_argument"]), Resource: argumentIndex(src["resource_argument"]),
		Action: argumentIndex(src["action_argument"]), Result: argumentIndex(result["index"]),
		ExpectedAction: wireText(p["action"]), Requested: wireText(p["decision"]),
		Allowed: wireItems(src["allowed"]), Denied: wireItems(src["denied"]),
	}, true
}
