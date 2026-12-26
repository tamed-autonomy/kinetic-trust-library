# KTP 3.0.0 Library coverage inventory

The human eligibility checkpoint builds on Library `4c7e858`. The baseline is
[RFC v3.0.0](https://github.com/nmcitra/ktp-rfc/tree/v3.0.0/specifications/conformance)
at `34408d4a77834fa32fec87c9dc5ce484b06401ba`. Of the 35 artifacts, 29 match
`spec/proposals` byte for byte. Four differ only in the fields listed below.
ROS2 matches in the v2 catalogue. Oracle consensus is absent from the Library.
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
| capacity-gate-v1 | exact | L/S/D | tagged_capacity_gate, readiness | Plan 17 at each level. Modeled A/E inputs. Observe actual veto effects separately. |
| charter-amendment-v1 | exact | L/D | charter_seek, charter_amendment | Tests select AM01–04, 07–09, 11, 16–18. Map remaining cases and runtime governance. |
| claims-substrate-v1 | exact | L/D | claim_substrate | Tests loop all 3. Qualify installation and provider evidence. |
| component-claims-v1 | exact | R | No direct test located | 27 fictional metadata cases. Validate a hermetic claim resolver separately from real release evidence. |
| component-profiles-v1 | status | R | No direct test located | Index of 7 profiles. Validate schema, artifact digests and role coverage at release. |
| consequential-action-execution-v1 | note | L/S/D | consequential_evidence, effect_budget | Earlier traceability cites E08/E27 and 24 schema checks. Map all 29 contract cases to tagged evidence. M01 exercises the RFC runner. |
| core-levels-v1 | exact | L/S | tagged_common_core, readiness | Plan 39 cases at three levels. Deployment claims need integration evidence. |
| decision-geometry-v1 | exact | L/S/D | geometry_verifier, geometry_carrier, decision_geometry_digest_proposal | Wheel 50 bodies, 21 carriers, 2 known answers. Live delivery and effects remain external. |
| demand-input-v1 | exact | L/D | tagged_demand_input | Plan 11 cases. Supplier independence is an installed source obligation. |
| demand-supplier-v1 | exact | L/D/R | installed_demand_verifier | Wheel 15 declarations and 37 rejections. Five tagged accepts have stale bindings. Separate RFC #242 fixture matches all 42. Preserve both provenances. |
| execution-observation-v1 | exact | L/D | execution_observation, installed_execution_observation | Tests loop all 3 projections. Verify complete observation and actual breach recording externally. |
| external-root-v1 | exact | L/D | root_projection_schema, installed_root, root_lifecycle, external_root_selection_proposal | Wheel 42 schema, 46 signed-fixture projections and 4 selection cases. Source status, chain facts and completeness remain modeled. |
| federation-v1 | exact | L/S/D | tagged_federation, federation, federated_sponsorship, federation_records | Wheel FD31–40 projections, including normalized inputs for FD34 and veto suppression for FD35. Map the remaining cases including existing FD27 tests, check attached constraints and verify current agreement truth and cross-zone execution. |
| hand-back-v1 | exact | L/S/D | tagged_hand_back, hand_back, formation_authority, counterparty_hand_back | Wheel 19 of 73 projections in tagged harness (HB-01-001, HB-03-001–004, HB-15-001–009, HB-16-001–005). Reconcile other cases and verify delivery and commit behavior. |
| human-privacy-lifecycle-v1 | exact | L/S/D | tagged_human_eligibility, tagged_privacy | Wheel H01–H13 at all three levels, P01–13 and P15 at Library boundaries. P14, review, correction, custody, actual deletion and recovery need product evidence. |
| missing-evidence-v1 | exact | L/D | missing_evidence_proposal | Wheel 9 configurations, 22 outcome shapes, 27 transitions, 1 weighting scenario and 6 backup cases. Providers establish observation authenticity and coverage. |
| native-transport-v1 | status | S/D with L primitives | request_association, geometry_carrier adjacent | No direct harness found in Library. Exercise 26 cases against actual authenticated transport. |
| nested-zones-v1 | exact | L/S/D | tagged_zones, enclosure, ingress | Wheel 16 projections. Signed fixtures and modeled topology do not establish live trust paths. |
| oracle-consensus-v1 | absent | D with L verification | native_capabilities, deployment_declaration adjacent | 32 cases if mesh claimed. Ordinary path rejects optional mesh. Need real fault and restart schedules for a claim. |
| outage-safety-v1 | exact | L/S/D | tagged_outage_safety, proof_expiry | Wheel O01–07, O13–14, O27, O29 ordinary checks. Model quorum and recheck the original proof. Verify actual caching, forwarding, safe transitions, effects and the O29 deployment matrix separately. Emergency remains outside scope. |
| person-standing-v1 | exact | L/D | tagged_person_standing | Wheel 16 of 18 at Library boundaries. PS04 and PS11 require product evidence. |
| por-friction-boundaries-v3 | exact | L/D | installed_standing, test_por_v3_proposal.py | Tests loop 18 boundaries. Recheck installed scoring with authenticated historical facts. |
| readiness-lifecycle-v1 | exact | L/S/D | readiness + _v3_readiness_lifecycle.py | Wheel 16 of 30 at Basic/Standard. Remaining 14 need external schedules or empirical evidence. |
| recognition-v1 | exact | L/D | recognition | Tests RC01–03. Confirm governance evidence. |
| request-binding-v1 | exact | L/S/D | request_association, proof_binding_digest_proposal | Wheel 63 cases, 70 associations and 2 known answers. Durable admission and cross-zone transport remain external. |
| ros2-reference-v0.1 | v2 path | L/D | test_pinned_vectors.py | Identical bytes in v2 catalogue. Seven cases need native v3 evidence if ROS2 is claimed. |
| software-substrate-execution-v1 | status, baseline | L/S/D | software_source_contract, software_restrictions, software_decision_shape, software_evidence | Tests 31 shapes and selected substages. Tag has 56 contract cases. Older traceability says 53. Map S54–56 and all remaining contract outcomes. |
| trajectory-lifecycle-v3 | exact | L/D | trajectory adjacent | No direct harness found for 28 cases. Verify head, issuer, predecessor, transition, migration and restore obligations. |
| trajectory-signatures-v3 | exact | L/D | trajectory | Wheel verifies 2 Level 2 records. Durable anchored history, lifecycle and cutover need separate evidence. |
| trust-proof-v3 | exact | L/S/D | tagged_installed_proof | Wheel 119 outcomes using configured fixture keys and modeled inventory. Actual provider trust remains external. |
| zone-boundary-v1 | exact | L/D | tagged_zones, boundary | Wheel 5 projections. Actual resource scope and affected parties require authenticated providers. |

## Next work by owner

1. **Library** — Map trajectory lifecycle, the remaining hand-back and
   federation cases, and charter governance. Check software substrate S54–56
   and reconcile the earlier consequential-action coverage against the tag.
2. **Deployment** — Prove the ordinary effect and expiry checks at actual
   enforcement points, including the O29 level and zone matrix. Collect
   evidence for human review, revocation, erasure and durable history.
   Evaluate optional emergency, mesh and ROS2 only for profiles claiming them.
3. **Release** — Reconcile the four metadata differences. Verify the claim
   resolver against the fictional vectors before assessing real component
   artifacts under the selected roles in [Component Conformance Profiles §2](https://github.com/nmcitra/ktp-rfc/blob/v3.0.0/specifications/component-conformance.md).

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
