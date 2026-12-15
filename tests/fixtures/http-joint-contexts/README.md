# Distinct typed callbacks at one wrapper coordinate

The Go stdio regression `TestHTTPJointRealSharedWrapperDifferentContexts`
loads these bytes into a temporary module. It records real `control` and
`json_class` observations for First/Second, then (*Pad).First/(*Pad).Second.
All four targets occur at `target(body, "[]")` inside `bridge`, on the same
HTTP body. The method pair uses two separately allocated Pad objects.

Each selected condition is TRUE. Their `shared_http_call` joint query is FALSE
because the two actual declarations cannot be one invocation. The physical
coordinate and source SHA-256 agree; wrapper parameters, callback targets and
method receivers remain distinct. These are real session observations, not
edited seeds. This negative result applies only to the requested combination.

Run from `postsca/go_analyzer` using the configured offline environment:

```text
go test -count=1 -v . -run TestHTTPJointRealSharedWrapperDifferentContexts
```

Optional `POSTSCA_HTTP_JOINT_RECORD` selects a new output directory for exact
condition/joint requests and responses plus the source and session journal.
These checks execute the Go analyzer, not an HTTP request or a network server.

The individual `condition` queries in this test omit `instance_ref` and stop
at the first established call to each target. A separate `http_instances`
query can enumerate multiple calls to the same symbol at one wrapper
coordinate. Receiver and source alternatives and intersections constructed
from synthetic seeds are labelled separately.
