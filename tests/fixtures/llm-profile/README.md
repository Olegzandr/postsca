# Archival replay recording

This fixture uses anonymized test data derived from a recorded offline replay.
The Office input (`context/example.docx`) is synthetic. Technical hashes were
regenerated when preparing the fixture. The recording is for pipeline tests
only and does not establish production admission.

`manifest.json` lists the saved generation and verification artifacts and their
final narrative responses. Each file matches the bytes under
`evidence/CVE-2019-11254/` in the bundled
[`cve-2019-11254-verification-review.zip`](../admission/cve-2019-11254-verification-review.zip).
The manifest records the archive and file hashes. The precise model and its
parameters were unavailable and remain `null`. The fixture contains no raw
provider response. Replay uses the saved files without calling a model provider.

Replay materializes these saved stage outputs into a new working package.
Historical dates, run metadata, commands, findings, recommendations and the
two completeness uncertainties remain unchanged. Current execution metadata,
commands and checks belong to the new pipeline journal. Seven files under
`generate/artifacts/reports/generation-run/` are archived auxiliary outputs
referenced by the generation report. They are copied as evidence and **never
executed** by the runner.

The 41 entries in `replay_bindings` declare the only permitted replay-time
substitutions: exact JSON pointers for SHA-256 values of newly executed
`reports/package-check.json` and `reports/structural-check.json`. Each points to
a file inside the new working package. The controller records the old and new
value for every substitution. The profile SHA-256 in generation and verification
reports is checked against the exact delivered draft bytes **before any
substitution**; a mismatch rejects the run. Neither those subject bindings nor
the generation-report hash may be rewritten. The generation report remains
byte-for-byte identical to the recording. Source hashes, profile fields,
assessment statuses, recommendations and historical model metadata are not
rewritten. Live model outputs do not use replay substitutions.

The draft in the bundled archive has SHA-256
`904c8243b34af9d3996a0d4890120fbd7db4e404c0114c1abf158a0f9f0f38d0`.
The archived `evidence/CVE-2019-11254/package-manifest.json` has SHA-256
`bb2c74cf98557248fb1d36eb34574ce10e9afb6887553ceede01794a54f8b37d`
(`origin.source_package_manifest_sha256` in `manifest.json`).

Negative tests create copies of this recording and deliberately damage an
artifact or make a mandatory condition unverified. Those changes are test
inputs; they are not part of this positive recording.
