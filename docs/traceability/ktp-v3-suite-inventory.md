# KTP 3.0.0 Library coverage inventory

The lifecycle and execution checkpoint builds on Library `678957a`. The baseline is
[RFC v3.0.0](https://github.com/nmcitra/ktp-rfc/tree/v3.0.0/specifications/conformance)
at `34408d4a77834fa32fec87c9dc5ce484b06401ba`. Of the 35 artifacts, 34 match
`spec/proposals` byte for byte. Oracle consensus is absent from the Library.
The inventory includes role metadata, conditional profiles and deployment
requirements. File counts do not measure release readiness.

Filenames omit `.json`. Harness names refer to `tests/unit/core/test_v3_<name>.py`
unless otherwise stated. L means Library, S means Service assembly, D means a
deployment or provider, R means release evidence. **Wheel** identifies a
specific installed replay in the [implementation plan](../plans/ktp-v3-reference-implementation.md).
**Plan** identifies earlier results without a suite-specific wheel pin.
**Tests** identifies unit coverage that still needs a case-by-case assessment.
All coverage is scoped to the behavior described.

| Tagged artifact | Bytes | Owner | Harness or adjacent tests | Evidence and remaining work |
|---|---|---|---|---|
| adjudication-token-v1 | exact | L/D | tagged_adjudication | Wheel 23 modeled cases. Deployment enforces rails and observes effects. |
| agent-identifiers-v3 | exact | L | tests/unit/test_agent_identity_v3_proposal.py | Installed tests loop 26 parse and 14 binding cases. |
| aggregation-empty-window-v1 | exact | L/D | readiness + _v3_aggregation_window_cases.py | Plan 6 consumer cases at three levels. Producer emission and persistence need external evidence. |
| breach-reconciliation-v1 | exact | L/D | tagged_repair, installed_repair | Wheel 46 modeled cases. Authenticate histories and persist records outside Library. |
| capacity-gate-v1 | exact | L/S/D | tagged_capacity_gate, readiness, unknown_input_at_use | Plan 17 at each level. Modeled A/E inputs. The situations of C14, C16 and C17 also pass through the whole evaluation, with other numbers. Observe actual veto effects separately. |
| charter-amendment-v1 | exact | L/D | charter_seek, charter_amendment | Wheel AM01–18 for amendment protections, seek and enforcement projections. Governance, classification of actual effects and enforcement remain external. |
| claims-substrate-v1 | exact | L/D | claim_substrate | Wheel loops all 3. Qualify installation and provider evidence. |
| component-claims-v1 | exact | R | tagged_component_claims | Wheel checks the installed schema with a test-only resolver for 27 fictional claims. Real release evidence remains outstanding. |
| component-profiles-v1 | exact | R | tagged_component_claims | Exact seven-role index checked against the fictional inventory. No actual component claim. |
| consequential-action-execution-v1 | exact | L/S/D | tagged_consequential, readiness, consequential_evidence, effect_budget | Wheel [E01–29 modeled outcomes](ktp-v3-consequential-replay.md). M01 checks the RFC runner. The target, observer and durable budget remain external. |
| core-levels-v1 | exact | L/S | tagged_common_core, readiness | Plan 39 cases at three levels. Deployment claims need integration evidence. |
| decision-geometry-v1 | exact | L/S/D | geometry_verifier, geometry_carrier, decision_geometry_digest_proposal | Wheel 50 bodies, 21 carriers, 2 known answers. Live delivery and effects remain external. |
| demand-input-v1 | exact | L/D | tagged_demand_input | Plan 11 cases. Supplier independence is an installed source obligation. |
| demand-supplier-v1 | exact | L/D/R | installed_demand_verifier | Wheel 15 declarations and 37 rejections. Five tagged accepts have stale bindings. Separate RFC #242 fixture matches all 42. Preserve both provenances. |
| execution-observation-v1 | exact | L/D | execution_observation, installed_execution_observation | Wheel loops all 3 projections. Verify complete observation and actual breach recording externally. |
| external-root-v1 | exact | L/D | root_projection_schema, installed_root, root_lifecycle, external_root_selection_proposal | Wheel 42 schema, 46 signed-fixture projections and 4 selection cases. Source status, chain facts and completeness remain modeled. |
| federation-v1 | exact | L/S/D | tagged_federation, federation, federated_sponsorship, federation_records | Wheel FD01–40 at applicable Library boundaries. FD02 rejects missing local capacity. FD24–25 use exact stake arithmetic. FD39–40 check routing plans. Actual governance, delivery, enforcement and home penalties remain external. |
| hand-back-v1 | exact | L/S/D | tagged_hand_back, hand_back, formation_authority, counterparty_hand_back | Wheel 69 of 73 projections. HB-01-002, HB-07-001, HB-07-003 and HB-11-004 need recovery, mutation traces, instrumentation and agent-visible state. Delivery, absence of counteraction and durable commits require host evidence. |
| human-privacy-lifecycle-v1 | exact | L/S/D | tagged_human_eligibility, tagged_privacy | Wheel H01–H13 at all three levels, P01–13 and P15 at Library boundaries. P14, review, correction, custody, actual deletion and recovery need product evidence. |
| missing-evidence-v1 | exact | L/D | missing_evidence_proposal, installed_environment | Wheel 9 configurations, 22 outcome shapes, 27 transitions, 1 weighting scenario and 6 backup cases. The installed verifier runs the weighting, the backup cases and every transition that evaluates a factor with a signal. Providers establish observation authenticity and coverage. |
| native-transport-v1 | exact | S/D with L primitives | tagged_transport | Wheel checks 14 of 26 via proof, association and carrier validators. The 12 cases in `DEPLOYMENT_ONLY` concern negotiation, routing, unsupported formats and migration. Test these at the adapter. |
| nested-zones-v1 | exact | L/S/D | tagged_zones, enclosure, ingress | Wheel 16 projections. Signed fixtures and modeled topology do not establish live trust paths. |
| oracle-consensus-v1 | absent | D with L verification | native_capabilities, deployment_declaration adjacent | 32 cases if mesh claimed. Ordinary path rejects optional mesh. Need real fault and restart schedules for a claim. |
| outage-safety-v1 | exact | L/S/D | tagged_outage_safety, proof_expiry | Wheel O01–07, O13–14, O27, O29 ordinary checks. Model quorum and recheck the original proof. Verify actual caching, forwarding, safe transitions, effects and the O29 deployment matrix separately. Emergency remains outside scope. |
| person-standing-v1 | exact | L/D | tagged_person_standing | Wheel 16 of 18 at Library boundaries. PS04 and PS11 require product evidence. |
| por-friction-boundaries-v3 | exact | L/D | installed_standing | Wheel loops 18 boundaries. Recheck installed scoring with authenticated historical facts. |
| readiness-lifecycle-v1 | exact | L/S/D | readiness + _v3_readiness_lifecycle.py | Wheel 16 of 30 at Basic/Standard. Tests run 25 of 30, nine more than the wheel, four of them in official_history_cases. The other 5 need external schedules or empirical evidence. |
| recognition-v1 | exact | L/D | recognition | Wheel RC01–03. Confirm governance evidence. |
| request-binding-v1 | exact | L/S/D | request_association, proof_binding_digest_proposal | Wheel 63 cases, 70 associations and 2 known answers. Durable admission and cross-zone transport remain external. |
| ros2-reference-v0.1 | exact | L/D | tagged_ros2 | Seven vectors run on the native envelope: decision, supervision, margin and known capacity. The test holds the open reference formulas. `tightenedAtMost` binds the provider that proposes a tighter speed. A ROS2 deployment claim needs separate evidence. |
| software-substrate-execution-v1 | exact | L/S/D | tagged_software, readiness, software_readiness, software_source_contract | Wheel S01–56 across 40 evidence and restriction projections, 8 signed consumption cases (with a lease and without one), 5 signature and binding cases and 3 freshness checks. Calibration, live observation and enforcement remain external. |
| trajectory-lifecycle-v3 | exact | L/D | tagged_trajectory_lifecycle, trajectory_state, official_history_cases | Wheel 23 of 28. Tests run all 28, T10, T23–25 and T28 for the Library's part only. Lineage, atomic activation, membership changes and the archive stay external. Snapshot checks cannot establish durable recovery. |
| trajectory-signatures-v3 | exact | L/D | trajectory | Wheel verifies 2 signed Level 2 records. See lifecycle row for separate cutover checks. |
| trust-proof-v3 | exact | L/S/D | tagged_installed_proof | Wheel 119 outcomes using configured fixture keys and modeled inventory. Actual provider trust remains external. |
| zone-boundary-v1 | exact | L/D | tagged_zones, boundary | Wheel 5 projections. Actual resource scope and affected parties require authenticated providers. |

## Cases that are not run

The unit tests run every other case in these files that the Library can run. This
list keeps a missing case from being mistaken for a passed one, and
`test_v3_official_case_coverage` compares it with the tests. A case that runs
covers the Library's part only: its calculation, check or refusal.

| File | Cases not run | Why |
|---|---|---|
| `outage-safety-v1.json` | O08, O09, O10, O11, O12, O15, O16, O17, O18, O19, O20, O21, O22, O23, O24, O25, O26, O28, O30 | Emergency powers. This Library has none: a deployment that declares `emergency_policy` cannot be installed. |
| `native-transport-v1.json` | `bare-v1-ambiguous`, `api-route-does-not-select-semantics`, `legacy-websocket-subprotocol`, `legacy-capability-list`, `unknown-transport-profile`, `unsupported-protobuf-request`, `unsupported-protobuf-response-only`, `future-protobuf-name-without-artifacts`, `failed-native-cannot-activate-legacy`, `legacy-route-isolated`, `renamed-protobuf-not-migration`, `migration-requires-fresh-evaluation` | Choosing a protocol for a connection. This Library has no network interface. |
| `readiness-lifecycle-v1.json` | R14, R22, R24, R28, R30 | Oracle agreement, running an assessment safely, changing an emergency policy, and evidence that an assessment predicts anything. |
| `hand-back-v1.json` | HB-01-002, HB-07-001, HB-07-003, HB-11-004 | Crash recovery, the place where a change is made, and what an agent can see. |
| `person-standing-v1.json` | PS04, PS11 | Keeping standing out of employment reviews, and giving explanations to everyone. |
| `human-privacy-lifecycle-v1.json` | P14 | Keeping a revocation after erasure, and approving a new enrollment. |
| `oracle-consensus-v1.json` | all 32 | An Oracle mesh. A deployment that declares `oracle_consensus` cannot be installed, so the file is not included here. |

## Next work by owner

1. **Library** — Keep the ordinary profile scoped to the installed verifiers.
   Complete the evidence for any additional claimed roles before enabling them.
   The original demand-supplier positives remain pinned alongside the corrected
   fixtures from RFC #242.
2. **Deployment** — Verify actual transports, release and retry behavior,
   protected state after restart, O29 across levels and zones, human review,
   revocation, erasure and delivery. Emergency, mesh and native ROS2 require
   separate evidence only for profiles claiming them.
3. **Release** — Select the actual component roles and check immutable package,
   suite and outcome evidence under [Component Conformance Profiles §2](https://github.com/nmcitra/ktp-rfc/blob/v3.0.0/specifications/component-conformance.md).
   The fictional claims use a test resolver. They establish no release status.

## RFC follow-up

- [Trajectory digest rule](https://github.com/nmcitra/ktp-rfc/blob/v3.0.0/specifications/trajectory-signatures.md#L77).
  The [tagged helper](https://github.com/nmcitra/ktp-rfc/blob/v3.0.0/scripts/trajectory_signatures.py)
  accepts SHA-384 for new archive and revalidation digests at Levels 1 and 2.
  Require SHA-256 there and SHA-384 at Level 3. Preserve the historical
  record hash with its original algorithm.
- [Hand-back §4.4](https://github.com/nmcitra/ktp-rfc/blob/v3.0.0/specifications/hand-back.md#L184)
  sends the agent a reason class and permits omission of numeric fields.
  [HB-11-004](https://github.com/nmcitra/ktp-rfc/blob/v3.0.0/specifications/conformance/hand-back-v1.json#L733)
  excludes denial reasons and threshold details from agent-visible state.
  Clarify what the immediate reply may contain, what the agent may retain,
  and how the coarse class differs from the sealed reason code.

## Fixture history

The earlier snapshot at Library `4c7e858` pinned these SHA-256 values.
Current digests and source commits are in the
[refresh manifest](../../spec/proposals/rfc-refresh-2026-10-29.json).
Only descriptive fields changed in these three files.

| Artifact | Previous SHA-256 |
|---|---|
| external-root-v1 | `58120d45641339fbd31f4dcda808747b210b28d2e31d45d7649e2f8c1bec4b41` |
| missing-evidence-v1 | `2aa9b199ef3478e2b6ff279d85faaaf537c86a0c3c6a3ce0212fea3336f755ec` |
| sensor-config-v3 | `a0556ecb686884fbb5e28bd97d49a950a499203d19443a9f285693463660de27` |
