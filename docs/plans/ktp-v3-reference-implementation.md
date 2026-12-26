# KTP v3.0.0 reference implementation plan

Baseline: [Ostrom v3.0.0](https://github.com/nmcitra/ktp-rfc/tree/v3.0.0), commit `34408d4a77834fa32fec87c9dc5ce484b06401ba`. The prior audit covered Library `e8ae5e0`. The 1.x Service dependency was a kickoff finding. Recheck both implementation heads and the selected packages for release.

## Architecture

| Owner | Contract |
| --- | --- |
| Library | Deterministic RFC evaluation, canonical artifact parsing and encoding, cryptographic checks, derived decisions and commit conditions. Expose stable typed inputs and results and injectable clock, key and evidence interfaces where required. |
| Service | Replaceable synchronous composition through Library's public API. Map the actual invocation and authenticated provider inputs to Library calls, preserve exact signed bytes and typed decision outcomes, and present the outcome and conditions to the enforcing product. |
| Reference deployment examples | Wire the two packages to concrete adapters. Demonstrate authenticated ingress, durable replay and audit, guarded dispatch, and recovery with a local reproducible deployment. Keep adapters outside both runtime packages. |
| Product and providers | Own authentication and evidence truth, policy configuration, storage, transport, keys, enforcement, effects, operations and human workflows. |

Flow: product reconstructs the actual invocation → Service invokes Library for proof/request binding, current readiness and applicable gates → Library returns a typed decision with supervision, constraints, bound context and earliest expiry → Service returns the decision and conditions → the product revalidates current state and atomically admits the exact permitted effect, then records the observed outcome. For remote effects, use a durable dispatch contract with target idempotency and reconciliation after uncertain outcomes. A delivery acknowledgment cannot establish execution. Failed prerequisites, stale snapshots and unsupported profiles terminate the applicable path without authority.

Expose pure Library evaluation independently of Service. Service may improve ergonomics but preserves Library's policy and wire semantics. Bind installed policy and protocol selections independently of incoming artifacts. Keep the v3 path native throughout. Preserve v2 releases for historical users and require fresh v3 issuance where the RFC requires it.

## Work and acceptance gates

| Phase | Work | Exit evidence |
| --- | --- | --- |
| 1. Establish scope | Inventory normative clauses across the tagged series, companion specifications, schema dependencies and all 35 tagged suites. Record clause/role, applicability, owner, implementation symbol, vector case, evidence and status. Use statuses implemented and verified, partial, missing, optional unsupported, upstream ambiguity and external obligation. | Every clause has a disposition. Every required case has a named harness or a tracked gap. Tag, build, declarations and artifact digests are pinned. |
| 2. Reconcile Library | Refresh tagged schema closures and vectors. Exercise trajectory signatures unchanged and use separate negative fixtures. Carry supplier fixture discrepancy upstream and keep the local corrected cases separate. Qualify common Core semantics (Soul, five factors, standing, tier, capacity and demand), full proof verification, request binding, geometry and readiness first. | Tagged cases run through public paths against expected outcomes. Preserve actual failures in the report. Confirm installed-package resource closure and reproducibility. |
| 3. Complete Library profiles | Trace boundary and governance, adjudication, person standing and eligibility, repair and hand-back, federation and nested zones, observation, privacy, trajectory and migration. Resolve verified deterministic gaps. Qualify stronger crypto and explicitly selected optional capabilities. Celestial needs a named Extended Trust Proof contract before implementing issuance/verification, trajectory binding and arrival validation. Emergency and Oracle mesh need their own reviewed contracts and runtime harnesses. | Pure rules and signed artifact cases pass for each implemented profile. Missing/unsupported profiles fail safely. Record RFC limits and ambiguities, including issue #238 and the ordinary/Celestial lifetime boundary. |
| 4. Compose Service | Adopt the public v3 Library API through one ordinary software path, then add applicable person, federation, continuing-use, repair and optional profile paths. Document provider contracts with input provenance, deadlines, error outcomes, exact bytes and commit bindings. | The same signed case produces the same protocol result through Library and Service. Test stale sources, failed clocks, replay, concurrent admission, changed policy or keys, queue delay and absent observations against the assembled reference deployment. |
| 5. Qualify and release | Build a clean v3 wheel and source distribution, finalize package pins and public exports, run both installed artifacts together, document migration, then publish versioned examples and evidence with the release. | A third party can install both packages, run an allow and a denial, reproduce role results, and see which profiles and deployment guarantees were exercised. |

## Claims and release evidence

Start with Library `core-evaluation-v1` and `trust-proof-verifier-v1`. Qualify `evaluator-pdp-v1` against the Service assembly when its authenticated invocation and gate cases pass. Assess `oracle-issuer-v1` with installed sources and keys. Exercise `pep-enforcement-v1`, `flight-recorder-v1` and `transport-federation-v1` on concrete deployment adapters before making claims for those roles. Basic, Standard and Full require whole-deployment evidence.

Publish the exact build, declaration digest, suite paths and hashes, harness revision, environment, schedules, per-case expected and observed results, and scope limits. Separate upstream defects from implementation defects. For the five tagged demand-supplier positives with stale digests, record the failing tagged expectation and test the corrected fixture under its own provenance. Resolve claim impact through an upstream correction or a documented scope and status consistent with the RFC. Use independently reproduced status only after actual independent reproduction.

Provide an install-from-release quickstart, Library-only examples, a runnable two-package reference deployment, adapter contracts, a v2 migration guide and a role/capability matrix. Demonstrate three end-to-end paths: a permitted operation, a safe rejection under missing or stale evidence, and restart/recovery with no duplicate effect or fabricated success. Add two-zone interoperability and other profile-specific scenarios as their roles qualify.

The initial supported profile is ordinary terrestrial v3. Full RFC coverage across both projects and their reference deployment also requires disposition of all other profiles. Track each unsupported optional profile as outstanding scope if the goal is complete feature coverage. An upstream ambiguity stays visible until resolved or narrowly profiled with its interpretation documented.

## Initial Core and proof evidence

| Tagged suite | Current evidence | Remaining qualification |
| --- | --- | --- |
| Trust Proof v3 | All 119 exact tagged proofs match their ordered outcomes under the packaged native schema and configured proof policy. | The run uses tagged public test keys, a modeled current inventory and institutional standing feed, and tagged signed External Root instruments. |
| Capacity gate | All 17 tagged cases run at each signed assurance level. Malformed values are rejected at request or geometry decoding and validation. The negative-threshold case fails at profile validation before producing a restrictive evaluator result. | Capacity fixtures use modeled authenticated geometry with the tagged values. |
| Core levels | All 39 tagged cases run against the shared paths. Separate Basic, Standard and Full fixtures exercise signed baselines, exact capacity and authenticated tier values, and the tagged proof-time and constraint rules. Declaration cases run at installation. | The signed Soul and prior-veto checks vary the relevant gate against the baseline operation. Tier cases classify authenticated standing and carry no claim of execution permission. |
| Aggregation empty window | The six tagged cases exercise the Library consumer boundary and signed Basic, Standard, and Full evaluation. Empty, flagged-zero, and missing-count entries remain unavailable and can restrict an operation. A single reading retains its defined statistics and has no variance. | Aggregator cases use the tagged output shapes as consumer input. Producer emission and host retention require transport adapter evidence. |
| Demand input | All 11 tagged vectors pass at the applicable Library boundaries. The installed Core uses the conservative maximum for missing, stale, or misbound input and preserves exact Stadium arithmetic. The Stadium migration case checks an offline declaration edit. | Supplier independence is established by the installed verifier and deployment review. Demand-supplier signing evidence and its upstream fixture discrepancy are tracked separately. |


### Installed Trust Proof replay

The `3.0.0.dev0` wheel built from Library commit
`c9071b27bb1eab910fdb125231a2b835e1f7e62f` passed all 119 tagged cases on
CPython 3.15 with cryptography 50.0.2. Wheel SHA-256
`0eb465e820cf29b758c8387b124d02e1736be36e0752b6eedc9b7d1a1ea97ae1`.

The test uses the packaged native schema, an explicit trusted subject class,
the configured ES256 or ES256/Ed25519 policy, a current key source, and the
installed External Root verifier. It compares the first decision reason,
proof validity and continuation signal. Proof inputs remain byte-for-byte
unchanged. Successful proof verification authorizes continuation to the
operation gates.

Run the replay from the checkout with the wheel and its `v3-proofs` extra
installed in an isolated environment:

```sh
python -E -m unittest tests.unit.core.test_v3_tagged_installed_proof
```


### Installed demand-supplier replay

The Library `3.0.0.dev0` wheel built from `ac2f33a` matched all 15
declaration cases and all 37 expected rejections in the exact tagged
`demand-supplier-v1.json`. The five expected accepts were unavailable with
maximum criticality. The separately retained pre-boundary test declaration
reproduced all 42 published value outcomes using the signed cases.

**Original tagged fixture discrepancy.** The signed payloads in `valid-value`,
`range-zero`, `range-one`, `equivalent-operation-member-order`, and
`freshness-at-inclusive-limit` bind the pre-boundary deployment digest
`sha256:8c0cac8c7bed63dade96df1a8b6562767324eeb3391b9409754299ed4c91fb9d`.
The tagged deployment digest is
`sha256:a5705d4e1f5481bf85978c9bdb28139bd244aec86dfa463d2291c8c94897b31f`.
The fixture deployment also aggregates `body.hardware.bmc_reachable` without
its required label set. Add that set to the declaration, recompute the
canonical digest, and reissue the affected signed fixtures while preserving
the deliberately invalid inputs and their intended checks. Library retains
strict declaration binding.

[RFC PR #242](https://github.com/nmcitra/ktp-rfc/pull/242) corrected both
issues on RFC main at `8ae25c351bdc1a734831e9647bc63e07ca73c68a`. Library
preserves the tagged bytes and separately pins that revision's fixture as
`spec/proposals/demand-supplier-rfc-242.json`. The corrected declaration
passes complete validation. All five accepts and 37 rejections match
through the installed demand verifier.



### Installed request-binding replay

The `3.0.0.dev0` wheel built from Library commit `044edca` matched all 70
association decisions across 63 cases in the exact tagged
`request-binding-v1.json`, including the nested Trust Proof reasons. Both
canonical-request and complete-proof known answers matched under SHA-256
and SHA-384. The replay uses the packaged native proof schema, configured
keys and External Root verification, and modeled invocation and atomic
replay adapters. Replay durability and cross-zone transport require
separate evidence.

Fixture SHA-256
`6be3c7624ea3ee5a08226a85025e90cf82b58cd1cb5901f181c4b8d45fd8cd32`.
Wheel SHA-256
`0eb465e820cf29b758c8387b124d02e1736be36e0752b6eedc9b7d1a1ea97ae1`.

Run from the checkout with the wheel and its `v3-proofs` extra installed:

```sh
python -E -m unittest tests.unit.core.test_v3_request_association tests.unit.core.test_v3_proof_binding_digest_proposal
```


### Installed decision-geometry replay

The `3.0.0.dev0` wheel built from Library commit `ac16551` matched all 50
body cases and 21 signed carrier cases from the exact tagged
`decision-geometry-v1.json`. Both canonical body and digest known-answer
records passed. The replay uses the packaged native proof schema, configured
fixture keys, installed External Root checks, and modeled authenticated
geometry reproduction. This qualifies verification of the tagged records
and carriers. Product enforcement and observed target effects require
separate evidence.

Fixture SHA-256
`63f95f2d58a77bbea595cf8a9e39b82d5a88c4439fece39c9f2e1d40766ebd81`.
Wheel SHA-256
`0eb465e820cf29b758c8387b124d02e1736be36e0752b6eedc9b7d1a1ea97ae1`.

Run from the checkout with the wheel and its `v3-proofs` extra installed:

```sh
python -E -m unittest tests.unit.core.test_v3_geometry_verifier tests.unit.core.test_v3_geometry_carrier tests.unit.core.test_v3_decision_geometry_digest_proposal
```


### Installed readiness lifecycle replay

The exact tagged `readiness-lifecycle-v1.json` contains 30 semantic
scenarios. The Library wheel built from `70fbe29` passed the modeled
Library-side assertions for R01, R03, R05–R11, R13, R16, R19, R20, R23,
R25 and R29 at Basic and Standard. The test uses signed assessments and
sidecars and modeled current sources. It exercises scope and lineage
binding, activation, the oldest observation and exclusive expiry
boundaries, independent assessor policy, and preservation of other denials.

The remaining 14 scenarios are tracked by case in the test harness.
They require deployment evidence such as authoritative activation and
recovery, atomic effect fencing, safe transitions, durable records, or
empirical assessment claims. Existing Library checks for protected
revalidation and other components are partial evidence for those outcomes.

Fixture SHA-256
`addfb92a147759a75b3d7d2717e0e3d57657914d81e40210c722701c21cb59f4`.
Wheel SHA-256
`0eb465e820cf29b758c8387b124d02e1736be36e0752b6eedc9b7d1a1ea97ae1`.

Run from the checkout with the wheel and its `v3-proofs` extra installed:

```sh
python -E -m unittest tests.unit.core.test_v3_readiness
```


### Installed trajectory signature replay

The `3.0.0.dev0` wheel built from Library commit `28160fb` verified both
tagged Ed25519 Level 2 records: genesis and successor. The test preserves
the published agent and Oracle signatures, loads the published public keys,
and supplies the published head anchors through a modeled authenticated
source. The installed verifier validates the successor against the
accepted genesis. Both known-answer payloads, record hashes and commit
intents match. Separate fixtures cover negative and stronger-policy cases.
The replay models the durable head and predecessor evidence.

Fixture SHA-256
`c2ab0193b941b398aa6bc58337aaa13b0c8820f113522693427bdc1582db3495`.
Wheel SHA-256
`0eb465e820cf29b758c8387b124d02e1736be36e0752b6eedc9b7d1a1ea97ae1`.

Run from the checkout with the wheel and its `v3-proofs` extra installed:

```sh
python -E -m unittest tests.unit.core.test_v3_trajectory
```


### Installed adjudication replay

The `3.0.0.dev0` wheel built from Library commit `41fb982` passed the 23
tagged adjudication scenarios at their Library boundaries. The test
translates the RFC's semantic vectors into signed test tokens, modeled
authenticated contexts, rail projections and whole-action demand inputs.
It checks token acceptance and absence, exclusive expiry, release scope
and supervision floors, demand monotonicity, and preservation of Soul
veto. For claims without a numeric lowering amount, the fixture proposes
zero to exercise the demand floor. The replay models combined inputs
through the Library components and does not observe enforcement or
target effects. Separate installed tests exercise signed rail changes
and native gate composition.

Fixture SHA-256
`e16c3b26b1de399060df56a7ec9d54d932b60e52bd1e3a863a5cb123ef0ecc97`.
Wheel SHA-256
`0eb465e820cf29b758c8387b124d02e1736be36e0752b6eedc9b7d1a1ea97ae1`.

Run from the checkout with the wheel and its `v3-proofs` extra installed:

```sh
python -E -m unittest tests.unit.core.test_v3_tagged_adjudication
```


### Installed person-standing replay

The `3.0.0.dev0` wheel built with the person-standing changes on top of
`1348fbe` passed the 16 Library cases in the tagged
[`person-standing-v1.json`](https://github.com/nmcitra/ktp-rfc/blob/v3.0.0/specifications/conformance/person-standing-v1.json).
PS01–03, PS05–10 and PS12–18 exercise signed-act composition, rejected inputs,
root selection and lapse, transfer, tier and operational capacity, sponsorship,
bond closure and the 999/1,000 signed-act boundary. PS03's Analyst result
uses the 70-point upper bound at zero risk. The actual generation-three
agent also has a tighter ceiling of 55.

The replay models the ledger, stress contribution, institutions, agreements,
and adapter facts. PS15 models IAL2 for a 16.5-point stake. PS16 supplies
IAL3 for a 40-point stake and uses expiry for closure. Separate tests verify
the tagged signed person bond, witness and Trust Proofs. Under KTP-IDENTITY
§§6–7, a person issuer's adapter must now supply authenticated `sponsor_ial`
for that bond at posting. This fact stays outside the proof schema.
[External Root §§1–2](https://github.com/nmcitra/ktp-rfc/blob/v3.0.0/specifications/external-root.md)
requires an undeclared chain to project as `none` with reason `missing`.
Person proofs with no root carry and enforce the 70-point ceiling alongside
all tighter limits.

Two outcomes in [KTP-CORE §5.1.1](https://github.com/nmcitra/ktp-rfc/blob/v3.0.0/rfc-src/ktp-core.md)
need product evidence. PS04 requires preventing use of standing for external
ranking. PS11 requires providing explanation and contest access regardless
of standing. Neither counts as a Library pass.

Fixture SHA-256
`46cbcb51ef38a03b8cf0ef72690cb133ca9a2705955064560577f7ce46a1831d`.
Wheel SHA-256
`1a1a7748bc9a8e29877597b17ca933c781b3d7c22ae3c61953544395dc964f31`.

Run from the checkout with the wheel and its `v3-proofs` extra installed.

```sh
python -E -m unittest tests.unit.core.test_v3_tagged_person_standing \
  tests.unit.core.test_v3_installed_person_standing tests.unit.core.test_v3_root_fixture_signatures \
  tests.unit.core.test_v3_person_claims tests.unit.core.test_v3_native_proof_profile \
  tests.unit.core.test_v3_tagged_installed_proof
```


### Installed human eligibility and related conformance checks

The `3.0.0.dev0` wheel built on Library `4c7e858` exercised H01–H13 from
[human-privacy-lifecycle-v1](https://github.com/nmcitra/ktp-rfc/blob/v3.0.0/specifications/conformance/human-privacy-lifecycle-v1.json)
at Basic, Standard and Full. These are 39 checks of modeled scenarios.
The installed verifier now requires the full deployment declaration and
checks the standing-policy digest strength against the trusted level.
The test declaration uses the corrected RFC #242 label set. An eligible
person can still receive a capacity veto for the same operation. A separate
signed readiness test keeps a revoked agent blocked despite a valid delegation.

The tests model registry snapshots and changes to the active evidence.
H05 and H13 check the review route and decision boundaries. Product evidence
is still needed for actual review and correction, authority legitimacy,
durability and dispatch. Privacy checks cover P01–13 and P15 at Library
boundaries. P14 requires revocation and re-enrollment in the product.

The same wheel exercises the [related tagged suites](../traceability/ktp-v3-suite-inventory.md).
The new coverage includes nested disclosure, exposure-only federation
messages, repair and hand-back evidence, and ordinary outage checks.
Positive reconciliation shorthand assumes unspecified acknowledgments
are present, as allowed by the fixture preamble. BR36 still rejects an
explicitly missing acknowledgment. The External Root fixture adapter
checks signatures and models registry and chain facts. Missing-evidence
tests derive feed readings from the supplied observations. Under
[Missing Evidence §2](https://github.com/nmcitra/ktp-rfc/blob/v3.0.0/specifications/missing-evidence.md),
positive thresholds bound age. At zero the provider must authenticate a
fresh observation for the current evaluation, even if the response precedes
the decision. Cached observations remain unavailable. Providers also
establish clock, source independence and population equivalence.

Human and privacy fixture SHA-256
`a6e9128061bdee9ffd5da0f773ee0ff477e1634fc464b0617e8b02f4aba7d2db`.
Wheel SHA-256
`74c7719a5bc020caf06a157852b8b617dd2e0cc8e95450a20cb2c58989060aef`.

Run from the checkout with that wheel and its `v3-proofs` extra installed.

```sh
python -E tools/run_required_tests.py --start-dir tests/unit --top-level-dir .
python -E tools/run_required_tests.py --start-dir tests_crypto --top-level-dir .
python -E tools/run_required_tests.py --start-dir tests_provider --top-level-dir .
```

### Installed lifecycle and execution replay

Library base `678957a79eca48463b58edf01e3eba7e96e67372` plus the lifecycle
and execution changes produced a `3.0.0.dev0` wheel with SHA-256
`34ceb5b3b5ac75e1a78afa0b9ae9b1657611bf6f4596f98c6a2480377613807b`.
The replay used CPython 3.15 and the `v3-proofs` extra. All 235 installed
Python and JSON files matched the checkout. The RFC tag remains the
baseline. See the [suite inventory](../traceability/ktp-v3-suite-inventory.md)
for per-suite scope and RFC follow-up.

The signed Standard checkpoint checks software consumption and conditional
release. Separate observations and authenticated ledger snapshots exercise
[the 29 consequential-action scenarios](../traceability/ktp-v3-consequential-replay.md).
The tests model a host. Actual target behavior, persistent recovery and
complete observation require independent evidence. No Service or RFC change
is part of this replay.

Reproduce in a clean environment from the Library checkout. The isolated
interpreter ignores any source path inherited through `PYTHONPATH`.

```sh
uv build --wheel
uv venv --python 3.15
uv pip install 'dist/kinetic_trust_library-3.0.0.dev0-py3-none-any.whl[v3-proofs]'
for suite in tests/unit tests_crypto tests_provider; do
  .venv/bin/python -E tools/run_required_tests.py --start-dir "$suite" --top-level-dir . || exit 1
done
.venv/bin/python -E tools/compile_catalog.py --check
.venv/bin/python -E tools/check_json_members.py
```

## Reference deployment progress

**Flight Recorder recovery is complete for the reference example.** [Service PR
#15](https://github.com/tamed-autonomy/kinetic-trust-service/pull/15) demonstrates
atomic audit and local effect persistence, rollback on audit failure, recovery
after reopening, and duplicate rejection. External anchoring, enterprise audit
services, and production retention and erasure remain product integration points.

The next qualification slice is the ordinary Core contract. The capacity
runner uses the exact tagged v3.0.0 capacity suite. On cases with declared outer
thresholds, the fixture explicitly supplies internal bands. The tests check
supervision and capacity behavior without treating an envelope result as
execution permission.
