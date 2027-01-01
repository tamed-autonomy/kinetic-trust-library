# Library contracts

Which part of KTP v3.0.0 each group of public names implements, the tests that
exercise it, and where it stops. The RFC baseline is
[`nmcitra/ktp-rfc` tag `v3.0.0`](https://github.com/nmcitra/ktp-rfc/tree/v3.0.0),
commit `34408d4a77834fa32fec87c9dc5ce484b06401ba`.

This table is written by hand. A row is a group of related contracts, not a claim
to every paragraph of its source. `Partial` means that the RFC asks a library for
something in that row that is still missing, and the last column says what. The
official test files are listed one by one in the
[suite inventory](ktp-v3-suite-inventory.md).

All names can be imported from `kinetic_trust_library`. Test names stand for
`tests/unit/core/test_v3_<name>.py`.

| Contract | RFC source | Main names | Tests | Status | Where it stops |
|---|---|---|---|---|---|
| Deployment declaration | [Deployment profile][profile] | `validate_deployment_declaration`, `digest_canonical_value` | `deployment_declaration`, `native_capabilities` | Implemented | Choosing and approving the policy is yours. |
| Identity roots and their life cycle | [External root][root], [Identity][identity] | `InstalledRootVerifier`, `InstalledLiveRootVerifier`, `select_assessed_roots` | `installed_root`, `live_root`, `root_lifecycle` | Implemented | A source supplies the complete, authentic inventory. |
| Sponsorship | [Identity, sponsorship bonds][identity] | `InstalledSponsorshipRepairVerifier`, `project_sponsor_capital`, `InstalledSponsorObligationsVerifier` | `sponsor_rules`, `sponsor_penalties`, `sponsorship_capital` | Implemented | The bond registry, and collecting a penalty, are yours. |
| Agent history and standing | [Trajectory signatures][trajectory], [Identity][identity] | `InstalledTrajectoryVerifier`, `InstalledTrajectoryChainVerifier`, `InstalledTrajectoryProposer`, `InstalledTrajectoryCoSigner`, `InstalledResilienceAttestationIssuer`, `InstalledResilienceHistoryVerifier`, `SoftwareResilienceTotal`, `add_software_resilience`, `InstalledStandingVerifier` | `trajectory`, `trajectory_state`, `trajectory_chain`, `trajectory_issuance`, `resilience_attestation`, `resilience_total`, `tagged_trajectory_lifecycle`, `installed_standing` | Partial | Records and resilience attestations are written and checked, also as a whole chain. Commit evidence of an Oracle mesh is not checked, and an attestation of a recovery is refused. Standing uses this verified history only if the caller passes it. Who keeps a total answers for the acts in it. |
| Environment and risk | [Sensors][sensors], [Missing evidence][missing] | `InstalledEnvironmentVerifier`, `read_aggregation_statistic` | `installed_environment`, `sensor_configuration`, `missing_evidence_proposal` | Implemented | A source collects and authenticates raw readings, and rejects outliers. It must itself normalize a category, or a method other than `min-max`. |
| Breach and repair | [Repair][repair] | `InstalledRepairVerifier`, `InstalledAmbientRepairVerifier`, `compose_ambient_ledger` | `installed_repair`, `resilience_total`, `installed_ambient`, `ambient_ledger`, `tagged_repair` | Implemented | Keeping the breach records is yours. |
| Soul gate | [Core, the Soul veto][core] | `InstalledSoulVerifier`, `SoulGateState` | `installed_soul`, `tagged_common_core` | Implemented | Reaching each authority is yours. |
| Action demand | [Demand supplier][demand] | `InstalledDemandVerifier`, `InstalledDemandClassifier`, `InstalledNormativeDemandVerifier` | `installed_demand_verifier`, `demand_classification`, `tagged_demand_input` | Implemented | The formula that rates an action comes from your adapter. |
| Core result and envelope | [Core][core], [Kinetic envelope][envelope] | `project_classified_native_core`, `project_comparable_envelope`, `classify_trust_tier`, `InstalledSupervisionVerifier` | `native_core_projection`, `tagged_capacity_gate`, `tagged_common_core`, `tagged_ros2`, `supervision_evidence` | Partial | The RFC defines no form for supervision evidence, so the form is this package's. A person's own act at a middle level is not checked. |
| Tiers, mass, hibernation and velocity | [Enforcement][enforce], [Core][core] | `InstalledZoneMassCeiling`, `advance_hibernation`, `calculate_trust_velocity` | `zone_mass`, `hibernation`, `trust_velocity` | Implemented | Storing the state between calls is yours. |
| Trust Proofs | [Trust Proof][proof], [Cryptography][crypto] | `InstalledProofIssuer`, `InstalledProofVerifier`, `NativeCoreClaimsSource`, `NativePersonClaimsSource` | `tagged_installed_proof`, `native_issuance`, `proof_revocation`, `oracle_key_life` | Implemented | Private keys and the live key list are yours. |
| Threshold signing evidence | [Cryptography, threshold signatures][crypto] | `InstalledThresholdPolicy`, `install_frost_ed25519_policy` | `evidence_refusals`, `native_capabilities` | Partial | Evidence of who took part is checked. No signing round runs here, and an Oracle mesh is refused. |
| Request binding and decision geometry | [Request binding][request], [Decision geometry][geometry] | `InstalledRequestAssociationVerifier`, `InstalledGeometryCarrierIssuer`, `InstalledGeometryCarrierVerifier`, `verify_archived_carrier` | `request_association`, `geometry_verifier`, `geometry_carrier` | Implemented | The replay store is yours. |
| Readiness, adjudication and one evaluation | [Operational readiness][readiness], [Core][core] | `InstalledReadinessVerifier`, `InstalledAdjudicationVerifier`, `InstalledNativeEvaluationVerifier` | `readiness`, `tagged_adjudication`, `native_end_to_end` | Implemented | A clear result is not permission. Your code decides and acts. |
| Zones and federation | [Zones][zones], [Federation][federation] | `InstalledBoundaryVerifier`, `InstalledEnclosureVerifier`, `InstalledIngressVerifier`, `InstalledFederationVerifier` | `tagged_zones`, `ingress`, `enclosure`, `tagged_federation` | Implemented | Zone discovery and carrying messages between zones are yours. |
| People | [Human eligibility][human] | `InstalledHumanEligibilityVerifier`, `InstalledHumanCapacityVerifier`, `InstalledPersonStandingVerifier` | `tagged_human_eligibility`, `tagged_person_standing`, `human_capacity` | Implemented | Measuring a person's capacity, and meaningful review, need your own evidence. |
| Clearance, stops and hand-back | [Hand-back][handback], [Relational dynamics][relational] | `InstalledClearanceVerifier`, `InstalledNonClearanceVerifier`, `InstalledHandBackVerifier` | `non_clearance`, `management`, `tagged_hand_back` | Implemented | Delivering a hand-back and stopping a running action are yours. |
| Software profile and observed effects | [Software profile][software], [Consequential evidence][effects] | `InstalledSoftwareDecisionIssuer`, `InstalledSoftwareConsumptionVerifier`, `InstalledSoftwareReadinessVerifier`, `InstalledConsequentialEvidenceVerifier` | `tagged_software`, `software_readiness`, `tagged_consequential`, `effect_budget` | Implemented | Observing the target, and durable budgets, are yours. |
| Personal evidence | [Privacy evidence][privacy] | `InstalledPrivacyEvidenceIssuer`, `InstalledPrivacyEvidenceReader`, `InstalledErasureReceiptVerifier` | `privacy_evidence`, `privacy_issuance`, `privacy_erasure`, `tagged_privacy` | Implemented | Key custody, retention and the deletion itself are yours. |

Passing these tests, or an official test file, is evidence about the named
contract only. It does not establish a Basic, Standard or Full deployment.

[profile]: https://github.com/nmcitra/ktp-rfc/blob/v3.0.0/specifications/deployment-profile.md
[root]: https://github.com/nmcitra/ktp-rfc/blob/v3.0.0/specifications/external-root.md
[identity]: https://github.com/nmcitra/ktp-rfc/blob/v3.0.0/rfc-src/ktp-identity.md
[trajectory]: https://github.com/nmcitra/ktp-rfc/blob/v3.0.0/specifications/trajectory-signatures.md
[sensors]: https://github.com/nmcitra/ktp-rfc/blob/v3.0.0/rfc-src/ktp-sensors.md
[missing]: https://github.com/nmcitra/ktp-rfc/blob/v3.0.0/specifications/missing-evidence.md
[repair]: https://github.com/nmcitra/ktp-rfc/blob/v3.0.0/rfc-src/ktp-repair.md
[core]: https://github.com/nmcitra/ktp-rfc/blob/v3.0.0/rfc-src/ktp-core.md
[demand]: https://github.com/nmcitra/ktp-rfc/blob/v3.0.0/specifications/demand-supplier.md
[envelope]: https://github.com/nmcitra/ktp-rfc/blob/v3.0.0/specifications/kinetic-envelope.md
[enforce]: https://github.com/nmcitra/ktp-rfc/blob/v3.0.0/rfc-src/ktp-enforce.md
[proof]: https://github.com/nmcitra/ktp-rfc/blob/v3.0.0/specifications/trust-proof.md
[crypto]: https://github.com/nmcitra/ktp-rfc/blob/v3.0.0/rfc-src/ktp-crypto.md
[request]: https://github.com/nmcitra/ktp-rfc/blob/v3.0.0/specifications/request-binding.md
[geometry]: https://github.com/nmcitra/ktp-rfc/blob/v3.0.0/specifications/decision-geometry.md
[readiness]: https://github.com/nmcitra/ktp-rfc/blob/v3.0.0/specifications/operational-readiness.md
[zones]: https://github.com/nmcitra/ktp-rfc/blob/v3.0.0/rfc-src/ktp-zones.md
[federation]: https://github.com/nmcitra/ktp-rfc/blob/v3.0.0/rfc-src/ktp-federation.md
[human]: https://github.com/nmcitra/ktp-rfc/blob/v3.0.0/specifications/human-eligibility.md
[handback]: https://github.com/nmcitra/ktp-rfc/blob/v3.0.0/specifications/hand-back.md
[relational]: https://github.com/nmcitra/ktp-rfc/blob/v3.0.0/rfc-src/ktp-relational.md
[software]: https://github.com/nmcitra/ktp-rfc/blob/v3.0.0/specifications/software-substrate-execution-profile.md
[effects]: https://github.com/nmcitra/ktp-rfc/blob/v3.0.0/specifications/consequential-action-execution-and-evidence.md
[privacy]: https://github.com/nmcitra/ktp-rfc/blob/v3.0.0/specifications/privacy-evidence.md
