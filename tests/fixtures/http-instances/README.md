# Finite HTTP call instances

The test application uses the synthetic API from [http-joint](../http-joint/api/)
through the [local Go module proxy](../go-proxy/). By default it calls `Label`.
The `pad` build tag switches the call to `(*Pad).Stamp`. The test selects a
matching profile to specify which symbol and arguments PostSCA should check.

The controls describe one admitted request per selected HTTP route. Native
tests invoke the handler with an ordinary JSON body. They establish the
result for that input only. The `unknown_continuation` case uses a
transformation outside the static model.

`unserved` registers a handler and returns from `main` without starting a server.
`dead` includes an uncalled function. Both cases have zero reachable instances.
The `local` case has a complete search but leaves HTTP control of the arguments
unknown. In `positive_unknown`, the first call satisfies the scenario even
though the search cannot continue past a later transformation.

## Regenerating the fixtures

The generated files are included in the repository. To regenerate them,
run this command from the repository root.

```bash
python tests/fixtures/http-instances/build-fixtures.py
```

The script overwrites the JSON files in the four test profile directories,
`app/mode_*.go`, `app/go.mod`, `app/go.sum`, `input.cdx.json` and
`expectations.json` in this fixture. It reads the shared `http-joint`
files without modifying them. Each of the 12 modes has an expected
instance count, a completeness flag and a verdict. Some modes also specify
the expected argument control values in call order.

To compare freshly generated files with the checked-in copies, run the
following test. It generates the files in a temporary directory.

```bash
python -m unittest -v tests.test_http_instances.HTTPInstanceFixtureTests
```
