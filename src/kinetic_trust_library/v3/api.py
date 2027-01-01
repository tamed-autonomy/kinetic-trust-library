"""Everything a product needs to install the native v3 evaluator, in one place.

It offers every installed checker and issuer, the evidence types that a product's
sources return to them, the failures those sources may raise, and the digests and
projections needed to bind them together. Other result types stay in their own
modules. These checkers return assessments or conditional commit conditions. They
never dispatch effects.
"""

# Deployment, time and exact values.
from .deployment_declaration import validate_deployment_declaration
from kinetic_trust_library.errors import KTPError, ValidationError, ProofFormatError
from .canonical_json import canonical_json
from .request_binding import digest_canonical_request, digest_canonical_value, digest_complete_proof
from .demand_operation import digest_demand_operation
from .wire_precision import project_wire_trust, wire_bound, wire_number
from .trust_velocity import AuthenticatedTrustMeasurement, calculate_trust_velocity
from .zone_mass import InstalledZoneMassCeiling
from .trust_tier import classify_trust_tier

# Who the agent is: roots, sponsorship, history and standing.
from .root_lifecycle import RootLifecycleEvent
from .sponsorship_capital import (
    BondCapital, BondViolation, SponsorObligation, calculate_bond_penalty,
    project_sponsor_capital, project_sponsor_obligations, transfer_ancestral_liabilities,
)
from .installed_sponsor_obligations import (
    AuthenticatedSponsorObligations, InstalledSponsorObligationsVerifier,
)
from .installed_root import (
    AuthenticatedRootInstrument, InstalledRootVerifier, RootVerificationFailure,
)
from .live_root import (
    AuthenticatedRootInventory, InstalledLiveRootVerifier, RootInventoryUnavailable,
)
from .assessed_root_selection import select_assessed_roots
from .sponsorship_repair import AuthenticatedSponsorshipContext, InstalledSponsorshipRepairVerifier
from .federated_sponsorship import (
    AuthenticatedFederatedSponsorshipContext, InstalledFederatedSponsorshipVerifier,
)
from .trajectory import (
    AuthenticatedGenesisSponsorship, AuthenticatedTrajectoryContext,
    InstalledTrajectoryVerifier, TrajectoryStateUnavailable,
)
from .trajectory_chain import AuthenticatedTrajectoryHistory, InstalledTrajectoryChainVerifier
from .trajectory_issuance import (
    AuthenticatedTrajectoryProposal, AuthenticatedTrajectorySigning,
    InstalledTrajectoryCoSigner, InstalledTrajectoryProposer,
)
from .resilience_attestation import (
    AuthenticatedResilienceFacts, AuthenticatedResilienceState,
    InstalledResilienceAttestationIssuer, InstalledResilienceHistoryVerifier,
)
from .software_por import (
    SoftwareResilienceTotal, add_software_resilience, software_resilience_act,
)
from .installed_standing import AuthenticatedStandingEvidence, InstalledStandingVerifier
from .installed_person_standing import (
    AuthenticatedPersonStandingContext, InstalledPersonStandingVerifier,
)

# What the environment allows: sensors, breaches, Soul and demand.
from .installed_environment import (
    AuthenticatedEnvironmentEvidence, InstalledEnvironmentVerifier, read_aggregation_statistic,
)
from .installed_ambient_repair import AuthenticatedAmbientContext, InstalledAmbientRepairVerifier
from .ambient_ledger import LedgerBreach, LedgerRepair, compose_ambient_ledger
from .installed_repair import (
    HARD_ENTRIES, AuthenticatedRepairContext, InstalledRepairVerifier, lift_repaired_ceiling,
)
from .soul import SoulGateState
from .hibernation import AuthenticatedHibernationState, HibernationState, advance_hibernation
from .installed_soul import AuthenticatedSoulResponse, InstalledSoulVerifier
from .installed_demand import (
    AuthenticatedDemandEvidence, DemandVerificationAdapter, DemandVerificationFailure,
    InstalledDemandVerifier,
)
from .demand_classification import DemandClassificationAdapter, InstalledDemandClassifier
from .normative_demand import AuthenticatedNormativeDemandContext, InstalledNormativeDemandVerifier

# Zones: boundaries, enclosure, crossings and federation.
from .boundary import AuthenticatedBoundaryContext, InstalledBoundaryVerifier
from .enclosure import (
    AuthenticatedEnclosureEvidence, EnclosureUnavailable, InstalledEnclosureVerifier,
)
from .ingress import (
    AuthenticatedIngressContext, AuthenticatedIngressReceipt, IngressReceiptInvalid,
    IngressUnavailable, InstalledIngressVerifier,
)
from .egress import AuthenticatedEgressEvidence, InstalledEgressProjector
from .federation import AuthenticatedFederationContext, InstalledFederationVerifier
from .installed_federation_records import (
    AuthenticatedFederationRecordContext, InstalledFederationRecordVerifier,
)
from .person_federation import InstalledPersonFederationVerifier

# Core, envelope and Trust Proofs.
from .core_projection import NativeCoreContext, NativeCoreProjection, project_classified_native_core
from .native_envelope import NativeEnvelopeThresholds, project_comparable_envelope
from .core_claims import NativeCoreClaimsSource
from .person_claims import NativePersonClaimsSource
from .native_issuance import InstalledProofIssuer, IssuedProof
from .native_proof_profile import RootProofBinding, native_schema_bundle
from .complete_proof_verifier import (
    AuthenticatedProofKeys, AuthenticatedProofStatus, InstalledProofVerifier,
    InstalledSchemaBundle, ProofVerificationResult,
)
from .proof_expiry import InstalledProofExpiryVerifier
from .threshold_assurance import (
    AuthenticatedThresholdParticipation, InstalledThresholdPolicy, Level3ThresholdBinding,
    ThresholdBinding, ThresholdParticipationSource,
)
from .frost_ed25519 import (
    FrostTranscript, FrostTranscriptSource, frost_participation_message,
    install_frost_ed25519_policy,
)

# One request: binding, geometry, readiness and the evaluator.
from .request_association import InstalledRequestAssociationVerifier, RequestContextFailure
from .carrier_association import AssociationGeometryCarrier
from .existing_association import (
    AuthenticatedExistingAssociation, InstalledExistingAssociationVerifier,
)
from .native_geometry import AuthenticatedGeometryAuthority, NativeGeometrySource
from .geometry_verifier import AuthenticatedGeometryReproduction, InstalledGeometryVerifier
from .geometry_issuance import InstalledGeometryCarrierIssuer
from .geometry_carrier import InstalledGeometryCarrierVerifier, verify_archived_carrier
from .installed_readiness import (
    AuthenticatedReadinessContext, InstalledReadinessVerifier, ReadinessVerificationFailure,
)
from .parameter_range import InstalledParameterRange
from .readiness_decision import InstalledReadinessDecisionVerifier
from .adjudication import (
    AdjudicationInvalid, AdjudicationUnavailable, AuthenticatedAdjudicationContext,
    AuthenticatedAdjudicationPayload, InstalledAdjudicationVerifier,
)
from .supervision_evidence import (
    AuthenticatedSupervisionContext, AuthenticatedSupervisionStatement,
    InstalledSupervisionVerifier, SupervisionInvalid, SupervisionUnavailable,
)
from .supervision_rails import (
    AuthenticatedRailContext, AuthenticatedRailPayload, InstalledSupervisionRailVerifier,
)
from .native_evaluation import (
    InstalledNativeEvaluationVerifier, NativeEvaluationResult, SoftwareEvaluationSource,
)

# People.
from .human_eligibility import (
    AuthenticatedHumanContext, HumanContextUnavailable, InstalledHumanEligibilityVerifier,
)
from .human_capacity import AuthenticatedHumanCapacityContext, InstalledHumanCapacityVerifier
from .installed_authority_separation import (
    AuthenticatedAuthoritySeparationContext, InstalledAuthoritySeparationVerifier,
)
from .installed_decision_review import (
    AuthenticatedDecisionReviewContext, InstalledDecisionReviewVerifier,
)

# Clearance, stops and hand-back.
from .clearance import (
    AuthenticatedClearanceContext, ClearanceAssessment, InstalledClearanceVerifier,
)
from .non_clearance import AuthenticatedNonClearanceContext, InstalledNonClearanceVerifier
from .installed_management import AuthenticatedManagementContext, InstalledManagementVerifier
from .mint_stop import AuthenticatedMintStopContext, InstalledMintStopVerifier
from .native_stop_resolution import (
    InstalledNativeAdjudicationStopResolver, InstalledNativeCapacityStopResolver,
    InstalledNativeReadinessStopResolver, InstalledNativeSoulStopResolver, NativeStopResolution,
    PreparedNativeStop,
)
from .hand_back import AuthenticatedHandBackContext, InstalledHandBackVerifier
from .hand_back_template import AuthenticatedTemplateContext, InstalledHandBackTemplateVerifier
from .bootstrap_hand_back import (
    AuthenticatedBootstrapHandBackContext, InstalledBootstrapHandBackVerifier,
)
from .counterparty_hand_back import (
    AuthenticatedCounterpartyContext, CounterpartyHandBackAssessment,
    InstalledCounterpartyHandBackVerifier,
)
from .installed_delivery import AuthenticatedDeliveryContext, InstalledHandBackDeliveryVerifier
from .installed_hysteresis import (
    AuthenticatedHysteresisContext, InstalledHandBackHysteresisVerifier,
)
from .reissue import AuthenticatedReissueContext, InstalledHandBackReissueVerifier
from .relational_decision import (
    AuthenticatedRelationalDecisionContext, InstalledRelationalDecisionVerifier,
)
from .relational_commit import (
    AuthenticatedRelationalCommitContext, InstalledRelationalCommitVerifier,
)
from .relational_reissue import (
    AuthenticatedRelationalReissueContext, InstalledRelationalReissueVerifier,
)

# The software execution profile and observed effects.
from .software_evidence import (
    AuthenticatedSoftwareContext, AuthenticatedSoftwareObservation,
    AuthenticatedSoftwarePrerequisite, InstalledSoftwareEvidenceVerifier, SoftwareInputError,
)
from .software_decision_signature import InstalledSoftwareDecisionSignatureVerifier
from .software_issuance import InstalledSoftwareDecisionIssuer, IssuedSoftwareDecision
from .software_consumption import (
    InstalledSoftwareConsumptionVerifier, SoftwareConsumptionAssessment,
)
from .software_readiness import InstalledSoftwareReadinessVerifier, SoftwareReadinessAssessment
from .software_checkpoint import InstalledSoftwareCheckpointVerifier, SoftwareCheckpointAssessment
from .software_stop_resolution import (
    InstalledSoftwareStopResolver, PreparedSoftwareStop, SoftwareStopResolution,
)
from .consequential_evidence import (
    AuthenticatedConsequentialEvidenceContext, ConsequentialEvidenceAssessment,
    InstalledConsequentialEvidenceVerifier,
)
from .effect_budget import (
    AuthenticatedEffectBudgetContext, EffectBudgetAssessment, InstalledEffectBudgetVerifier,
)
from .consequential_release import (
    ConsequentialReleaseAssessment, InstalledConsequentialReleaseVerifier,
)
from .installed_execution_observation import (
    AuthenticatedExecutionObservationContext, InstalledExecutionObservationVerifier,
)

# Personal evidence.
from .privacy_evidence import (
    AuthenticatedPrivacyAccess, AuthenticatedPrivacyArchive, InstalledPrivacyEvidenceReader,
    InstalledPrivacyEvidenceVerifier, PrivacyAccessUnavailable, PrivacyArchiveUnavailable,
)
from .privacy_issuance import (
    AuthenticatedPrivacyIngest, AuthenticatedPrivacyKeyStorage, InstalledPrivacyEvidenceIssuer,
)
from .privacy_erasure import (
    AuthenticatedErasureContext, ErasureContextUnavailable, InstalledErasureReceiptVerifier,
)


KTP_SPEC_TAG = "v3.0.0"
KTP_SPEC_COMMIT = "34408d4a77834fa32fec87c9dc5ce484b06401ba"


__all__ = (
    "KTP_SPEC_TAG", "KTP_SPEC_COMMIT",
    # Deployment, time and exact values.
    "validate_deployment_declaration", "KTPError", "ValidationError", "ProofFormatError",
    "canonical_json", "digest_canonical_request", "digest_canonical_value",
    "digest_complete_proof",
    "digest_demand_operation", "project_wire_trust", "wire_bound", "wire_number",
    "AuthenticatedTrustMeasurement", "calculate_trust_velocity", "InstalledZoneMassCeiling",
    "classify_trust_tier",
    # Who the agent is: roots, sponsorship, history and standing.
    "RootLifecycleEvent", "BondCapital", "BondViolation", "SponsorObligation",
    "calculate_bond_penalty", "project_sponsor_capital", "project_sponsor_obligations",
    "transfer_ancestral_liabilities", "AuthenticatedSponsorObligations",
    "InstalledSponsorObligationsVerifier", "AuthenticatedRootInstrument",
    "InstalledRootVerifier", "RootVerificationFailure", "AuthenticatedRootInventory",
    "InstalledLiveRootVerifier", "RootInventoryUnavailable", "select_assessed_roots",
    "AuthenticatedSponsorshipContext", "InstalledSponsorshipRepairVerifier",
    "AuthenticatedFederatedSponsorshipContext", "InstalledFederatedSponsorshipVerifier",
    "AuthenticatedGenesisSponsorship", "AuthenticatedTrajectoryContext",
    "InstalledTrajectoryVerifier", "TrajectoryStateUnavailable",
    "AuthenticatedTrajectoryHistory", "InstalledTrajectoryChainVerifier",
    "AuthenticatedTrajectoryProposal", "AuthenticatedTrajectorySigning",
    "InstalledTrajectoryCoSigner", "InstalledTrajectoryProposer",
    "AuthenticatedResilienceFacts", "AuthenticatedResilienceState",
    "InstalledResilienceAttestationIssuer", "InstalledResilienceHistoryVerifier",
    "SoftwareResilienceTotal", "add_software_resilience", "software_resilience_act", "lift_repaired_ceiling",
    "AuthenticatedStandingEvidence", "InstalledStandingVerifier",
    "AuthenticatedPersonStandingContext", "InstalledPersonStandingVerifier",
    # What the environment allows: sensors, breaches, Soul and demand.
    "AuthenticatedEnvironmentEvidence", "InstalledEnvironmentVerifier",
    "read_aggregation_statistic", "AuthenticatedAmbientContext",
    "InstalledAmbientRepairVerifier", "LedgerBreach", "LedgerRepair", "compose_ambient_ledger",
    "HARD_ENTRIES", "AuthenticatedRepairContext",
    "InstalledRepairVerifier", "SoulGateState", "AuthenticatedHibernationState",
    "HibernationState", "advance_hibernation", "AuthenticatedSoulResponse",
    "InstalledSoulVerifier", "AuthenticatedDemandEvidence", "DemandVerificationAdapter",
    "DemandVerificationFailure", "InstalledDemandVerifier", "DemandClassificationAdapter",
    "InstalledDemandClassifier", "AuthenticatedNormativeDemandContext",
    "InstalledNormativeDemandVerifier",
    # Zones: boundaries, enclosure, crossings and federation.
    "AuthenticatedBoundaryContext", "InstalledBoundaryVerifier",
    "AuthenticatedEnclosureEvidence", "EnclosureUnavailable", "InstalledEnclosureVerifier",
    "AuthenticatedIngressContext", "AuthenticatedIngressReceipt", "IngressReceiptInvalid",
    "IngressUnavailable", "InstalledIngressVerifier", "AuthenticatedEgressEvidence",
    "InstalledEgressProjector", "AuthenticatedFederationContext", "InstalledFederationVerifier",
    "AuthenticatedFederationRecordContext", "InstalledFederationRecordVerifier",
    "InstalledPersonFederationVerifier",
    # Core, envelope and Trust Proofs.
    "NativeCoreContext", "NativeCoreProjection", "project_classified_native_core",
    "NativeEnvelopeThresholds", "project_comparable_envelope", "NativeCoreClaimsSource",
    "NativePersonClaimsSource", "InstalledProofIssuer", "IssuedProof", "RootProofBinding",
    "native_schema_bundle", "AuthenticatedProofKeys", "AuthenticatedProofStatus",
    "InstalledProofVerifier", "InstalledSchemaBundle", "ProofVerificationResult",
    "InstalledProofExpiryVerifier", "AuthenticatedThresholdParticipation",
    "InstalledThresholdPolicy", "Level3ThresholdBinding", "ThresholdBinding",
    "ThresholdParticipationSource", "FrostTranscript", "FrostTranscriptSource",
    "frost_participation_message", "install_frost_ed25519_policy",
    # One request: binding, geometry, readiness and the evaluator.
    "InstalledRequestAssociationVerifier", "RequestContextFailure",
    "AssociationGeometryCarrier", "AuthenticatedExistingAssociation",
    "InstalledExistingAssociationVerifier", "AuthenticatedGeometryAuthority",
    "NativeGeometrySource", "AuthenticatedGeometryReproduction", "InstalledGeometryVerifier",
    "InstalledGeometryCarrierIssuer", "InstalledGeometryCarrierVerifier",
    "verify_archived_carrier",
    "AuthenticatedReadinessContext", "InstalledReadinessVerifier", "InstalledParameterRange",
    "ReadinessVerificationFailure", "InstalledReadinessDecisionVerifier", "AdjudicationInvalid",
    "AdjudicationUnavailable", "AuthenticatedAdjudicationContext",
    "AuthenticatedAdjudicationPayload", "InstalledAdjudicationVerifier",
    "AuthenticatedSupervisionContext", "AuthenticatedSupervisionStatement",
    "InstalledSupervisionVerifier", "SupervisionInvalid", "SupervisionUnavailable",
    "AuthenticatedRailContext", "AuthenticatedRailPayload", "InstalledSupervisionRailVerifier",
    "InstalledNativeEvaluationVerifier", "NativeEvaluationResult", "SoftwareEvaluationSource",
    # People.
    "AuthenticatedHumanContext", "HumanContextUnavailable", "InstalledHumanEligibilityVerifier",
    "AuthenticatedHumanCapacityContext", "InstalledHumanCapacityVerifier",
    "AuthenticatedAuthoritySeparationContext", "InstalledAuthoritySeparationVerifier",
    "AuthenticatedDecisionReviewContext", "InstalledDecisionReviewVerifier",
    # Clearance, stops and hand-back.
    "AuthenticatedClearanceContext", "ClearanceAssessment", "InstalledClearanceVerifier",
    "AuthenticatedNonClearanceContext", "InstalledNonClearanceVerifier",
    "AuthenticatedManagementContext", "InstalledManagementVerifier",
    "AuthenticatedMintStopContext", "InstalledMintStopVerifier",
    "InstalledNativeAdjudicationStopResolver", "InstalledNativeCapacityStopResolver",
    "InstalledNativeReadinessStopResolver", "InstalledNativeSoulStopResolver",
    "NativeStopResolution", "PreparedNativeStop", "AuthenticatedHandBackContext",
    "InstalledHandBackVerifier", "AuthenticatedTemplateContext",
    "InstalledHandBackTemplateVerifier", "AuthenticatedBootstrapHandBackContext",
    "InstalledBootstrapHandBackVerifier", "AuthenticatedCounterpartyContext",
    "CounterpartyHandBackAssessment", "InstalledCounterpartyHandBackVerifier",
    "AuthenticatedDeliveryContext", "InstalledHandBackDeliveryVerifier",
    "AuthenticatedHysteresisContext", "InstalledHandBackHysteresisVerifier",
    "AuthenticatedReissueContext", "InstalledHandBackReissueVerifier",
    "AuthenticatedRelationalDecisionContext", "InstalledRelationalDecisionVerifier",
    "AuthenticatedRelationalCommitContext", "InstalledRelationalCommitVerifier",
    "AuthenticatedRelationalReissueContext", "InstalledRelationalReissueVerifier",
    # The software execution profile and observed effects.
    "AuthenticatedSoftwareContext", "AuthenticatedSoftwareObservation",
    "AuthenticatedSoftwarePrerequisite", "InstalledSoftwareEvidenceVerifier",
    "SoftwareInputError", "InstalledSoftwareDecisionSignatureVerifier",
    "InstalledSoftwareDecisionIssuer", "IssuedSoftwareDecision",
    "InstalledSoftwareConsumptionVerifier", "SoftwareConsumptionAssessment",
    "InstalledSoftwareCheckpointVerifier", "SoftwareCheckpointAssessment",
    "InstalledSoftwareStopResolver", "PreparedSoftwareStop", "SoftwareStopResolution",
    "AuthenticatedConsequentialEvidenceContext", "ConsequentialEvidenceAssessment",
    "InstalledConsequentialEvidenceVerifier", "AuthenticatedEffectBudgetContext",
    "EffectBudgetAssessment", "InstalledEffectBudgetVerifier", "ConsequentialReleaseAssessment",
    "InstalledConsequentialReleaseVerifier", "AuthenticatedExecutionObservationContext",
    "InstalledExecutionObservationVerifier",
    # Personal evidence.
    "AuthenticatedPrivacyAccess", "AuthenticatedPrivacyArchive",
    "InstalledPrivacyEvidenceReader", "InstalledPrivacyEvidenceVerifier",
    "PrivacyAccessUnavailable", "PrivacyArchiveUnavailable", "AuthenticatedPrivacyIngest",
    "AuthenticatedPrivacyKeyStorage", "InstalledPrivacyEvidenceIssuer",
    "AuthenticatedErasureContext", "ErasureContextUnavailable",
    "InstalledErasureReceiptVerifier",
)
