# HTTP joint acceptance inputs

Synthetic ordinary APIs `Label` and `(*Pad).Stamp` live in the immutable local
module `example.org/http-joint-api@v1.0.0`. This is not a real CVE. Both take two
strings. The app serves one typed handler and passes the successfully read body
through a function parameter and wrapper. Build tags choose the API or a domain
change. No dangerous YAML or native network experiment is used.

The expected outcomes were saved in `expectations.json` before the new CLI tests
were run. `profiles/` selects symbols and arguments without changing the source.
`argument1` changes the common selected argument; `mixed-arguments` requests
control of argument 0 and a property of argument 1 while claiming a shared
argument. Individual TRUE values cannot justify that assignment.

`any-first` and `any-last` differ only in branch order; their other branch asks
for actual JSON class membership of an unknown HTTP body. `two-feasible` repeats
the class condition on the same selected value and requires a shared witness.
The expected UNKNOWN of `not-unknown` is strong Kleene negation.

The `branch` build assigns different values in mutually exclusive arms selected
by `r.Method`. The bounded HTTP model does not establish that predicate, so
reachability, control and shape remain UNKNOWN with no invented joint witness.

The `exhausted` build reads the same body twice. Argument 0 receives the first
complete body; argument 1 receives the empty remainder. Changing only the
profile argument must change control and shape from TRUE to FALSE. Sharing a
request object does not make the two concrete read results interchangeable.

`build-fixtures.py` recreates the profiles, the local HTTP module under
`../go-proxy/example.org/http-joint-api/` and `dependency-manifest.json`.
Go verifies this synthetic module against `app/go.sum`. Public analyzer
dependencies use the normal Go module cache and proxy settings.

Run from the repository root after setting up the environment with
`python scripts/check.py python`:

```text
python -m tests.test_http_joint_registry --record ../http-joint-results -v
```

The recorded results include actual CLI commands, exit codes and the unchanged
source hashes. Cross-case session controls and rejection of forged receipts are
tested separately in the shared HTTP-joint contract tests.
