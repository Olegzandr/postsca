package main

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"slices"
	"strings"

	"example.org/postsca-go-analyzer/internal/program"
	"example.org/postsca-go-analyzer/internal/protocol"
)

func wireBuildParameters(raw any, ref protocol.ProjectRef) (map[string]any, error) {
	params, ok := raw.(map[string]any)
	if !ok {
		return nil, fmt.Errorf("build_parameters must be an object")
	}
	for key, value := range params {
		switch key {
		case "GOOS", "GOARCH", "CGO_ENABLED", "GOVERSION":
			if text, ok := value.(string); !ok || text == "" {
				return nil, fmt.Errorf("build_parameters/%s must be a non-empty string", key)
			}
		case "tags":
			tags, ok := value.([]any)
			if !ok || !slices.EqualFunc(tags, ref.Tags, func(a any, b string) bool { return a == b }) {
				return nil, fmt.Errorf("build_parameters/tags must match project_ref.tags")
			}
		default:
			return nil, fmt.Errorf("unknown build parameter %q", key)
		}
	}
	return params, nil
}

type contextAttachment struct {
	identity       *program.ContextIdentity
	observationErr error
}

// A malformed controller envelope is a protocol error. Failure to identify or
// match a supplied external recording affects only conditions using that input.
func (contract wireContract) attachTargetContext(s *program.Session, raw any) (contextAttachment, error) {
	var result contextAttachment
	envelope, ok := raw.(map[string]any)
	if !ok {
		return result, fmt.Errorf("target_context must be an object")
	}
	build, _ := envelope["binary_sha256"].(string)
	config, _ := envelope["configuration_id"].(string)
	text, hasDoc := envelope["json_utf8"].(string)
	path, _ := envelope["path"].(string)
	digest := strings.TrimPrefix(build, "sha256:")
	decoded, err := hex.DecodeString(digest)
	if digest == build || err != nil || len(decoded) != sha256.Size || hex.EncodeToString(decoded) != digest ||
		strings.TrimSpace(config) == "" || (!hasDoc && len(envelope) != 2) || (hasDoc && (path == "" || len(envelope) != 4)) {
		return result, fmt.Errorf("invalid target context controller envelope")
	}
	id, err := s.TraceIdentity(context.Background())
	if err == nil && (id.TargetID == "" || id.SourceID == "") {
		err = fmt.Errorf("target context requires one selected executable package with a source snapshot")
	}
	if err != nil {
		result.observationErr = err
		return result, nil
	}
	result.identity = &program.ContextIdentity{TargetID: id.TargetID, SourceID: id.SourceID, BuildID: build, ConfigurationID: config}
	if !hasDoc {
		return result, nil
	}
	var document map[string]any
	reader := json.NewDecoder(strings.NewReader(strings.TrimPrefix(text, "\ufeff")))
	reader.UseNumber()
	err = reader.Decode(&document)
	if err == nil {
		if trailing := reader.Decode(new(any)); trailing != io.EOF {
			err = fmt.Errorf("trailing data after context document")
		}
	}
	if err == nil {
		err = contract.targetContext.Validate(document)
	}
	if err == nil {
		s.TargetContext, err = program.NewTargetContext(text, path, *result.identity)
	}
	result.observationErr = err
	return result, nil
}
