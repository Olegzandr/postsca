package protocol

// HTTPPathProof is negotiated by http-path/1. Its identity distinguishes
// invocation contexts which share a physical call site in a wrapper.
type HTTPPathProof struct {
	Model            string `json:"model"`
	PathID           string `json:"path_id"`
	Scope            string `json:"scope"`
	TargetEvidence   int    `json:"target_evidence"`
	ChainEvidence    []int  `json:"chain_evidence"`
	ArgumentIndex    *int   `json:"argument_index,omitempty"`
	ArgumentEvidence *int   `json:"argument_evidence,omitempty"`
	ByteRelation     string `json:"byte_relation,omitempty"`
}
