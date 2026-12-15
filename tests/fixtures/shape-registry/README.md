# Registry shape controls

These synthetic profiles test the existing `json.array_of_strings` class. They
are not YAML vulnerability profiles and do not alter the stored CVE profiles.
`expectations.json` sets the default CVE verdict to `UNKNOWN`. The local main
module has no release version and the profiles cover only selected scenarios.
The `no-service` case (build tag `unserved`) expects `EXCLUDED` for both APIs.
The complete call search finds no served invocation, so `reachable=FALSE`
decides the verdict even though `shape=UNKNOWN`.

`Label(string, string)` and `(Pad).Stamp(string, string)` are selected by the
profile. Build tag `pad` changes which callback the unchanged source passes to
the returned HTTP handler. The callback is forwarded through a wrapper with a
named return value. The unchanged `raw` build has body bytes converted to a
string in argument 0 and the independent literal `independent` in argument 1.
Changing only the profile switches the checked argument.

Build tags select a single source-domain case:

| Tag | Actual value or source domain | Expected class results |
|---|---|---|
| default (`raw`) | Complete admitted body converted to a string | actual UNKNOWN; feasible TRUE |
| `literalvalid` | Fixed array of strings | actual TRUE; feasible TRUE |
| `literalinvalid` | Fixed non-JSON string | actual FALSE; feasible FALSE |
| `suffix` | Body plus a non-whitespace `!` suffix | feasible FALSE |
| `small` | Handler returns when byte length exceeds 1 | feasible FALSE |
| `large` | Handler returns when byte length exceeds 8 | feasible TRUE, witness `[]` |
| `unknown` | Unsupported `strings.TrimSpace` transformation | UNKNOWN |
| `unserved` | Router registration without serving it from main | feasible UNKNOWN |
| `branch` | Unresolved environment-dependent branch | UNKNOWN |
| `byte` | Byte-slice API selected for `value.string` | UNKNOWN; no implicit conversion |

The profiles for the byte-type boundary select `ByteLabel` and `(BytePad).Stamp`.
They do not assert that a `[]byte` argument is a Go string.

Run from the project root in the review environment. By default, the module
removes its temporary output directory after the run.

```text
python -m tests.test_shape_registry -v
```

To keep the reports, expectations, commands, exit codes and logs, pass
`--record` with a fresh output directory for each run.

```text
python -m tests.test_shape_registry -v --record reports/shape-registry
```

A full run produces 29 `postsca analyze --analysis-mode registry` reports.
`results.json` summarizes the 28 main reports (14 cases on each of two APIs).
The separate mixed case in
`bounded-control/analysis.json` expects a CVE verdict of `UNKNOWN`. It
checks `reachable=TRUE`, `controlled=UNKNOWN`, and `shape=TRUE` in that order,
so uncertainty about unrestricted control cannot abort the independent shape
check. The tests check request/snapshot identity,
profile-selected symbols/arguments, physical source coordinates and SHA-256,
and class-domain proofs. Protocol forgery checks do not modify source reports.

Ten native Go test processes each exercise five ordinary request bodies.
Each API runs under `raw`, `literalvalid`, `suffix`, `small` and `large`.
The tests use local `httptest` requests without opening a network listener.
These observations verify specific input/output pairs and early returns.
They do not establish arbitrary client authority, public network exposure,
or static feasibility of a class.
