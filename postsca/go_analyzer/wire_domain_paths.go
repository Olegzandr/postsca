package main

import (
	"context"
	"fmt"

	"example.org/postsca-go-analyzer/internal/handlers"
	"example.org/postsca-go-analyzer/internal/protocol"
)

func (s *wireSnapshot) domainPaths(request wireObject, ref protocol.ProjectRef) (wireObject, error) {
	if len(request) != 4 || request["protocol_version"] != wireVersion || request["snapshot_id"] != s.id ||
		request["request_id"] != "domain-static-paths" || !s.domainStatic {
		return nil, fmt.Errorf("invalid domain static paths request")
	}
	paths, err := handlers.DomainStaticPaths(context.Background(), s.program, ref)
	if err != nil {
		return nil, err
	}
	return wireObject{"request_id": request["request_id"], "protocol_version": wireVersion,
		"snapshot_id": s.id, "status": "OK", "paths": paths}, nil
}
