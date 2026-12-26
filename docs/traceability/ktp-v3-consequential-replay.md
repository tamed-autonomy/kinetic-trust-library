# Consequential action replay against RFC v3.0.0

[Tagged vectors](https://github.com/nmcitra/ktp-rfc/blob/34408d4a77834fa32fec87c9dc5ce484b06401ba/specifications/conformance/consequential-action-execution-v1.json)
have SHA-256 `628c8154210e7005a177a79656e241da2faca79cede3b3ba788282b796b3f2ed`.
The installed Library wheel has SHA-256
`34ceb5b3b5ac75e1a78afa0b9ae9b1657611bf6f4596f98c6a2480377613807b`.
See the [replay instructions](../plans/ktp-v3-reference-implementation.md#installed-lifecycle-and-execution-replay)
and [case harness](../../tests/unit/core/test_v3_tagged_consequential.py).

A positive release result supplies conditions to the host. A separate test
uses signed observations to establish evidence state. The harness models
the protected inventory, target revisions and observer. No real target,
durable transaction, network retry or process restart ran here. These results
describe only the Library stages. The RFC runner owns its M01 integrity case.

| Case | Expected | Observed at the Library boundary |
|---|---|---|
| E01 | Release, dispatched, reservation retained | Conditional release, signed dispatch and held units. Repeat blocked. |
| E02 | No release, withheld | Proof expired at queue exit. Separate signed non-dispatch verified. |
| E03 | No release, withheld | Changed parameters rejected. Non-dispatch verified. |
| E04 | No release, withheld | Substituted destination rejected. Non-dispatch verified. |
| E05 | No release, unknown | Changed target revision blocked release. No effect observation. |
| E06 | No second invocation, retain | Prior dispatch blocked another attempt and still consumed units. |
| E07 | No second invocation, identity collision | Changed fingerprint returned an identity collision. |
| E08 | No second release, at most 4 units left | Six more units denied with 4 left. |
| E09 | No release, withheld | Unavailable budget modeled by an expired snapshot. Evaluation rejected it and verified independent non-dispatch. |
| E10 | No release, unknown | Required recorder unavailable. No dispatch or effect inferred. |
| E11 | Unknown, no retry, retain | Intent alone left the outcome unknown and the reservation held. Retry blocked. |
| E12 | Dispatched, no retry, retain | Signed dispatch verified. Held units and no retry. |
| E13 | Confirmed effect, no retry | Signed target confirmation verified. Retry blocked. |
| E14 | Unknown, no retry, retain | Conflicting signed observations reconciled to unknown. Held units and no retry. |
| E15 | Unknown, no release or retry, retain | Unresolved reservation blocked both. Restored inventory missing the reservation was rejected. |
| E16 | No release, unknown | Readiness change blocked release. Denial supplied no observation. |
| E17 | No release, withheld | Release blocked. The tagged observer signature, request, protected path and interval matched. |
| E18 | Unknown | HTTP success supplied no authenticated effect observation. |
| E19 | No retry, retain | A newly signed decision left the uncertain reservation in place and retry blocked. |
| E20 | Stop original operation, require safe transition | Checkpoint rejected continued use and required a safe transition. |
| E21 | No second invocation, retain | The durable request still matched prior dispatch. Transport identity is outside the budget key. |
| E22 | No release, unknown | Unavailable current observation blocked the unexpired decision. |
| E23 | Retry eligible | A fresh signed decision and verified prior non-dispatch produced budget conditions for attempt 2. The host still needs full release validation. |
| E24 | No commit-time guarantee | Unsupported target atomicity yielded no commit conditions or guarantee. |
| E25 | Unknown, retain | Timeout supplied no observation. Units remained held. |
| E26 | No effect, retain | Signed no-effect observation refined dispatch. Units remained held. |
| E27 | Second request eligible, unchanged decision, 4 units left | Three units fit the remaining 4. Signed decision bytes were unchanged. |
| E28 | No release, unknown | Denied. Invalid observer evidence could not establish non-dispatch. |
| E29 | No release, unknown | Denied. Observer evidence named another request. |
