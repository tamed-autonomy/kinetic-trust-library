# Native v3 evaluation path (unreleased)

This branch implements a provisional software-agent path against pinned RFC
proposals. It is an API-only Library path. Source access, durable replay,
readiness, remaining authorization and execution belong to installed adapters
and the consuming product. The public package is the prerelease `3.0.0.dev0`.

In this guide, "the Service", "the host", "the caller" and "the consuming
product" all mean the application that adopts the Library. They do not mean the
`kinetic-trust-service` package, which only joins an application to its
installed policy. That package's
[list of duties](https://github.com/tamed-autonomy/kinetic-trust-service/blob/main/docs/duties.md)
gathers them in one place.

## Flow

1. Install immutable deployment and classifier profiles and the corresponding
   demand, Soul, standing, root and environmental verification adapters.
2. Derive `NativeClassifiedDemand` with `InstalledDemandClassifier`. Its separate
   classifier profile requires an absolute URI `id`, `version`, common-scale
   `unit: "ktp-action-risk-points"` and a nonempty `formula` description. The
   adapter receives those exact canonical profile bytes with each call. It owns
   actual implementation of that formula; the Library checks per-invocation
   restrictive ordering. The profile digest cannot substitute for that work.
3. Use `project_classified_native_core` to bind every assessment to one
   deployment, operation and evaluation time. Standing identifies the executing
   `actor`; the requester remains separately identified by operation `subject`.
4. Install `NativeCoreClaimsSource` with the Core snapshot, standing, Core
   context and immutable issuer metadata. Use `InstalledProofIssuer` to sign
   through a private-key adapter and check the completed proof with the installed
   full verifier. Veto proof details must come from authenticated Soul responses.
5. Install `NativeGeometrySource` with that claims source, classified demand,
   exact compact proof, proof verifier, geometry profile, authority adapter,
   decision ID and the trusted clock-health state. Its `request_bytes` property
   produces the canonical request using the classifier's exact ID/digest.
   `produce(evaluated_at=...)` derives the geometry body; `reproduce(...)`
   independently derives it without receiving any candidate record.
6. Use `InstalledGeometryVerifier` against a trusted native source, then
   `InstalledGeometryCarrierIssuer` with an installed signing adapter and carrier
   verifier. The issuer checks the body before signing and the complete carrier
   afterward. Expiry is the earliest supporting proof, signing-key, evaluation
   profile or other installed supporting expiry.
7. `AssociationGeometryCarrier` connects the signed record to
   `InstalledRequestAssociationVerifier`. The invocation adapter independently
   reconstructs actual identities, delegation, defaults, classification and
   replay domain. The replay adapter must reserve request and issuer/JTI maps
   atomically in authoritative durable state. `RB_BOUND` remains a prerequisite,
   not permission to execute.

## Native geometry profile

This is Library installation configuration, not a new RFC declaration. Supply
RFC 8785 canonical immutable bytes containing exactly:

```json
{
  "id": "urn:ktp:profile:native-geometry-example",
  "release": "unreleased-v3.0.0",
  "evaluator": "urn:ktp:evaluator:example",
  "core_deployment_digest": "sha256:<exact deployment payload digest>",
  "input_order": "layer-then-name-v1",
  "numeric_convention": "exact-decimal-boundaries-binary64-margin-v1",
  "constraint_policy": "retain-grant-and-prior-v1",
  "sources": {
    "soul": "urn:ktp:source:soul",
    "core": "urn:ktp:source:core",
    "environment": "urn:ktp:source:environment",
    "demand": "urn:ktp:source:demand",
    "authority": "urn:ktp:source:authority"
  },
  "magnitudes": {"max_calls": {"unit": "calls", "direction": "maximum"}},
  "thresholds": {
    "veto": 0,
    "assisted_floor": 0.05,
    "metacognitive_floor": 0.1,
    "allow": 0.2
  }
}
```

The digest placeholder must be replaced. The bands are an example, not universal
KTP thresholds: veto/allow must match the installed deployment declaration.
`thresholds: null` is accepted only when that declaration is absent. The named
constraint policy keeps the pointwise minimum of authenticated grants and prior
ceilings, including prior-only restrictions. It adds no product-specific shaping
formula. Magnitude units and maximum direction are declared in this installed
profile and authenticated by the source contract; undeclared names reject.

The evaluator applies the deployment's declared margins again and does not take
the geometry's word for them. A signed geometry whose own A and E leave a margin
at or below `m_veto` must report `silent_veto` (`DG_ORDER`); between `m_veto`
and `m_allow` it must report at least `metacognitive` (`DG_CONSTRAINTS`). Which
of the middle levels applies belongs to the geometry profile, so the evaluator
checks only that minimum. It also projects the current Core reading, in the order
of KTP-CORE 6.7:

- `TRUST_INSUFFICIENT`: the action no longer fits, or the margin is at or below
  `m_veto`.
- `SOFTWARE_TIER_RESTRICTED`: the action fits, but the tier does not allow it.
- `SOFTWARE_SUPERVISION_RAISED`: every input is measured, and the reading requires
  stricter supervision than the geometry carries, so a new geometry is needed.

One of the five Risk Factors can go silent after the proof was signed. It then counts
as the highest stress (KTP-CORE 5.2), and the numbers above are a conservative
estimate. No proof that permits can be signed meanwhile, so a new geometry would not
help. The evaluation raises the level itself: to `assisted`, or to `regulated` when
the margin of the estimate lies between `m_veto` and `m_allow`. The kinetic envelope
asks for at least `assisted`, and for more as the margin falls. Only the geometry's
own profile knows where its middle bands begin, so between the margins Library takes
the strictest one. The action then needs the evidence of that level, as with any
middle level. An estimate never opens Admin, which needs stable conditions, and never
changes hibernation or trust velocity. Other evidence, such as the ambient state,
keeps its own reason when it is missing, and the action is refused.

`NativeEvaluationResult.live_reading_bytes` holds the numbers behind that result:
`evaluated_at`, `undefined_inputs`, `risk` and a `capacity` with the same members as
the geometry's. `capacityKnown: false` marks `risk` and `E` as an estimate. Both are
rounded as in the proof and the geometry, so equal inputs give equal numbers. Record
it with every result, and not only with a refusal: an action can go on with an
unknown input, and then only this reading names it (KTP-CORE 6.8).
`canonical_geometry_bytes` is signed evidence from an earlier moment and can still
show a pass. The value is `None` when a check stopped the evaluation before the
reading was used.

A software evidence profile may tighten the deployment's margins but not loosen
or omit them. This is a Library reading of KTP-CORE Section 6.7, not published
text. Human capacity profiles are not checked, because the RFC does not say
whether software margins apply to a separately measured human capacity.

The authority adapter implements:

```python
verify(*, evaluation_profile_bytes, deployment_profile_bytes, operation_bytes,
       compact_proof, evaluated_at) -> AuthenticatedGeometryAuthority
```

It authenticates current, invocation-bound prior supervision, grants and their
complete evidence. Its response contains canonical `payload_bytes` and retained
`evidence_bytes`. The closed payload is `{prior, grant}`. An observed prior has
`{state: "observed", supervision, ceilings: {magnitude: maximum}}`; an observed
grant has `{state: "observed", ceilings: {...}}`. A missing branch has only
`{state: "absent"|"unanswered"|"stale"|"undefined"}`. A product that has no prior
restrictions must establish an observed baseline explicitly; absence is not
silently treated as stable. Source evidence must be resolvable and authenticated.

Binding is checked before Soul; Soul stops before the authority adapter is
queried. An inherited veto or unavailable prior stops later stages. Missing
required numeric inputs or grants do not acquire a fabricated measurement.
Capacity and equality use exact values; the profiled margin is binary64 display
from the exact ratio. Unknown software standing does not produce an authorizing
capacity record. Query inputs retain installed framework names, using a stable
digest alias when a name exceeds the record's 255-character bound. Inputs are
sorted by layer then name, with sorted evidence digests and matching undefined
entries in the same order.

## Current root verification

`InstalledLiveRootVerifier(instrument_verifier, inventory_source, context_bytes,
expected_zone)` can be installed as the full proof verifier's root predicate.
The context is immutable independently authenticated subject/class, deployment,
generation/lineage and hop-bound configuration. It does not come from the proof.
The inventory source implements `resolve(context_bytes=..., evaluated_at=...)`
without receiving the candidate and returns `AuthenticatedRootInventory` with
the complete instrument-byte tuple, retained inventory evidence, exact context,
current checked-at time and established no-credit reason. It must authenticate
inventory completeness and currentness; an outage cannot be called an empty set.

Every use reassesses instruments and current lifecycle through the installed
instrument verifier, selects the strongest eligible root and binds its exact
projection to the proof. Stale/mismatched inventory or unavailable source state
rejects. A changed lifecycle can require fresh proof issuance even within its
ten-second lifetime. `RootProofBinding` remains the exact-snapshot primitive;
it must not be reused as though its snapshot were a fresh current-state query.

The full proof result retains a sealed root result bound to the exact payload
bytes and current evaluation time. Request association and readiness-sidecar
results retain their full proof verification, including fresh root evidence.
Products can use the retained source evidence in their effect-fencing protocol;
the Library neither persists nor atomically fences external state by itself.

Tests verify actual RFC test instrument, Oracle-witness and lifecycle-event
signatures. Their envelope and unsafe public keys are test-only. They do not
define a production instrument format or establish actual exposure, chain truth,
current registries or inventory completeness.

### Who the sponsor is

A sponsored agent's proof names its sponsor. `NativeCoreClaimsSource` issues that
claim only when the root selection holds an authentic bond for this agent, signed
by that sponsor. The bond may have ended: an expired bond gives no root credit,
and the 70 cap applies, but it still answers who is accountable. A bond that
failed validation does not count.

A receiving verifier may hold no bond. The tagged Trust Proof case `sponsored`
accepts such a proof, so this Library does too, with the same 70 cap. If the
receiver does hold an authentic bond for the agent, the claim must match it. No
proof may name its own subject as the sponsor.

## Current readiness prerequisite

`InstalledReadinessVerifier(deployment_profile_bytes, readiness_profile_bytes,
adapter, conformance_level, receiving_zone)` installs the separately approved
profile and trusted zone. Its `evaluate(attestation_bytes, actual_operation=...,
evaluated_at=..., clock_healthy=...)` returns a sealed prerequisite result.
It never increases standing, adds a component to E_base or permits execution.

The adapter's `resolve` receives those immutable profiles, canonical operation,
trusted evaluation time/level and receiving zone, without the candidate
attestation. It returns `AuthenticatedReadinessContext` with canonical bytes for
the independently reconstructed readiness request, authenticated current state
and trusted key registry projection. It must establish running artifact/configuration
bindings, actual scope/environment, registry competence/independence and evidence,
approved governance/profile relationships, current durable epoch/active digest,
challenge/check evidence and key revocation. A timestamp or digest label alone
does not establish any of those facts.

The parameters of the request have to be exactly those of the test. As an option,
`parameter_ranges=(InstalledParameterRange(range_bytes), ...)` lets one test count for
every set of parameters inside of a range that was declared and signed. That is a rule
of this package and no part of KTP: read [its specification](parameter-ranges.md) first.

Current state contains exactly `profile_id`, `profile_digest`,
`deployment_profile_digest`, `assessor_registry_digest`,
`minimum_profile_version`, `readiness_epoch`, `active_attestation_digest`,
`challenge`, `checked_at` and `status`. Live status must be active and its
checked-at time equal the current evaluation second. Authenticated key entries
bind `kid`, `subject`, `zone_id`, `purpose`, `alg`, `kty`, `crv`, public JWK
coordinates, `not_before`, `not_after`, and `revoked: false`. Assessor and decision
purposes are respectively `ktp-readiness-attestation-v1` and
`ktp-readiness-decision-v1`. An Ed25519 or Ed448 key with a non-canonical encoding
or of small order is refused, because anyone could sign with it. The same check
covers Trust Proof, trajectory and privacy keys. An encoding that is no point on the
curve is refused too, since it can never verify a signature.

`InstalledReadinessDecisionVerifier(readiness_verifier, proof_verifier,
threshold_policy=None)` cannot be built at Level 2 or 3 without a
`threshold_policy`; Level 1 needs none. Its `verify` method
accepts complete canonical sidecar and attestation bytes, a derived
`RequestAssociationResult`, and current time/clock health. It requires
`RB_BOUND`, freshly queries readiness again, re-verifies the exact ordinary
proof, and verifies the sidecar's purpose-separated signature and complete
request/proof/epoch/evidence/expiry binding. Ordinary request replay reservation
therefore precedes this check; reservation is not permission or an effect.
Products must fence current state and complete remaining ordinary authorization
before protected effects, and apply their declared safe transition on lost
conditions. No cached positive readiness result can replace the live query.

The standalone assessment verifier supports the reference's classical strength
checks, including P-384/Ed448 for Level 3. At Level 3 the sidecar also needs an
ordinary proof verifier with an installed hybrid signature source, and its
threshold policy is 3-of-5. Key custody and broader conformance requirements
remain the deployment's.

## Combined native evaluation

`InstalledNativeEvaluationVerifier(association_verifier, readiness_verifier,
local_geometry_verifier=None, local_evaluated_at=None,
local_profile_expires_at=None, repair_verifier=None, ambient_verifier=None, ...)`
composes the paths above. Always install `repair_verifier` and `ambient_verifier`:
without both, every action is refused as `REPAIR_POLICY_REQUIRED`. Association, readiness
and local geometry must use the same installed ordinary proof verifier. Local
use requires an independently installed geometry verifier, trusted evaluation
time and profile-expiry ceiling. Protected use consumes the exact signed carrier
retained by request association and rejects a supplied unsigned alternative.

`verify` takes the canonical request and association, exact compact proof,
readiness decision/attestation bytes, actual invocation evidence, current time
and clock health; local use additionally supplies the geometry body bytes.
The sealed `NativeEvaluationResult` retains association, current readiness/full
proof/root evidence, original canonical geometry, effective supervision and
immutable constraint bytes. Its expiry is the earliest record/profile, readiness
sidecar or ordinary-proof expiry. Consumer projections must preserve all producer
ceilings at the same or lower maxima and cannot lower supervision.

`NATIVE_PREREQUISITES_VALID` means these independently installed prerequisites
were verified for this invocation and snapshot. It is not execution permission.
Readiness failure returns `silent_veto` while retaining verified constraints;
record mismatch stops before readiness lookup. A level between `stable` and
`silent_veto` is valid only with [evidence that the supervision took
place](#evidence-that-supervision-took-place). The service still establishes
remaining ordinary authorization, execution budgets and target semantics, and
atomically fences source state with protected effects. No positive cached result permits continuing after lost
conditions or expiry.

### Source outages

An installed source that fails with a connection, storage or other unexpected
error is an unavailable input, not a crash. The evaluator returns
`silent_veto` with a reason that names the missing input, for example
`RB_REPLAY_STATE`, `READINESS_UNAVAILABLE`, `BOUNDARY_UNAVAILABLE` or
`SOFTWARE_SOURCE_UNAVAILABLE`, and the Library logs the exception type on the
`kinetic_trust_library.v3` logger. It omits the message, which may quote private
evidence. The host must still record the decision. A `ValidationError` still
reaches the caller: it means contradictory evidence or a wrong installation.

Some failures keep an existing reason. A readiness threshold source gives
`READINESS_THRESHOLD_UNVERIFIED`. Root and ingress sources give `RB_PROOF`, and
the retained proof result names `TP_INVARIANT` with `ROOT_UNAVAILABLE`, or
`TP_INGRESS`. The log shows that an outage caused them. Clearance handles an
outage of its own registry source as `CLEARANCE_SOURCE_UNAVAILABLE`; an error
from another hand-back source still reaches the caller and permits nothing.

The live Soul reading is the first gate after request binding. A veto that
arrives after issuance is reported as `SOVEREIGNTY_CONSTRAINT`, and an unanswered
Soul query as `SOVEREIGNTY_UNDETERMINED`, whichever later gate would also stop
the action. The evaluator consults `software_source` once, at that point, and
checks the rest of the same reading after readiness. If the source cannot supply
a usable reading, the evaluator does not know the Soul state: the result is still
`silent_veto`, with the reason of the first later gate that stops, or a
`SOFTWARE_*` reason. Query Soul first in the source and return
`project_classified_native_core` at once when it is not clear, so that an outage
of other evidence cannot hide a veto.

### Checks that were not installed

Every deployment installs a repair policy and an ambient breach policy. The
repair policy finds breaches nobody has reconciled. The ambient policy measures
the zone's breaches against its repair capacity. If either is missing, the
evaluator refuses every action with `REPAIR_POLICY_REQUIRED`: nobody asked
whether a breach is open, and KTP-CORE 6.8 does not let an unanswered input
permit. A live Soul stop and a refused boundary are still reported first.

The proof verifier also needs a source of current proof revocations. Without one
the evaluator refuses every action with `PROOF_REVOCATION_REQUIRED`. Software
also needs a `hibernation_source`, or its actions end with
`HIBERNATION_POLICY_REQUIRED`.

A Level 2 readiness decision verifier needs a 2-of-3 threshold policy and a
Level 3 verifier needs 3-of-5 and hybrid signatures. Construction fails without
them.

Adjudication, boundary, federation, normative demand and supervision policies
depend on what the deployment declares. Without a supervision policy, an action
at a middle level ends with `SUPERVISION_POLICY_REQUIRED`. `NativeEvaluationResult.checks_not_installed` names each
policy the deployment left out, including on a valid result.
`PersonStandingAssessment.identity_ceiling_applied` and
`TrajectoryVerificationResult.continuity_checked` report the same kind of gap.
Record them with the decision; an absent check is not a passed one.

## Signed trajectory history

`InstalledTrajectoryVerifier(expected_context_bytes, adapter)` verifies native
`ktp-trajectory-v3` records against independently authenticated chain state.
The immutable expected context contains `trusted_level`,
`trusted_profile_digest`, `expected_agent`, `expected_zone`, `expected_chain`
and `minimum_record_format: "ktp-trajectory-v3"`. It also names the digest of the
installed sponsorship policy that checks a first record. The adapter's
`resolve(expected_context_bytes=..., checked_at=...)` receives no candidate.
It returns `AuthenticatedTrajectoryContext(state_bytes, trusted_keys_bytes,
evidence_bytes)` with canonical state and independently authenticated key data.

State contains exactly `checked_at`, `context`, `head`, `predecessor`,
`predecessor_context` and `migration`, plus `predecessor_rules` from the third
record on and `advancement` when the agent moves up a generation. The current context and check second must
match the installed expectation. `head` is the independently authenticated
complete final-head binding from the RFC, including final record hash and
commit intent. The resolver must verify the actual required commitment protocol,
unique durable head selection, current configuration/format floor and registry;
a mutable pointer or `committed` flag cannot establish those facts.

Genesis uses null predecessor and predecessor context. A continuation carries
the accepted complete predecessor and its independently approved historical
context, allowing authorized profile/key transitions without trusting the
predecessor's own assertions. The verifier checks both records' signatures,
complete hashes, exact sequence/hash/state continuity and strictly increasing
event timestamps. Key metadata uses the shared purpose-bound JWK projection
described above. The agent's key must be valid at the event time and at the Oracle's
attestation time, because the event time is the agent's own word. The Oracle's key must
be valid at its attestation time. History does not expire simply because a signing key
later reaches its validity end. The agent and its Oracle must be two different parties.
Current revocation and evidence admissibility remain resolver obligations.

A pair of records shows the birth and the generation step of those two records only.
From the third record on, the resolver must therefore add `predecessor_rules` to its
state: the `verification_rules` value that a verified result gave for the predecessor.
Store it with each accepted head. If it is missing, or names an older rule set, the
result is `TRAJECTORY_HISTORY_REQUIRED`. Verify the [whole chain](#checking-a-whole-chain)
to repair that. This member is a Library format. The value also says whether the
[numbers in the records](#numbers-that-cannot-be-true) were checked. A verifier that
checks them needs a predecessor for which they were checked too.

Every record's lineage stage must derive from its generation, and a generation
may not fall or rise by more than one between adjacent records. KTP-IDENTITY also
requires rate and location limits but leaves their values to the deployment.
Supply them as `continuity_profile_bytes`, an immutable object with `id`,
`version`, `formula: "adjacent-record-continuity-v1"`,
`maximum_transaction_rate` (records per second) and `minimum_traversal_seconds`,
a list of `{from, to, seconds}`. A location change that is not listed is refused.
Without the profile, `continuity_checked` is false on an otherwise verified
result: the limits were not checked. This profile is a Library format.

### Numbers that cannot be true

Signatures show who wrote a record, not that its state was possible. Supply the
evaluation profile as `evaluation_profile_bytes`, and the verifier also compares the
numbers in the record with each other. It refuses the record when:

- `friction` is not the five-factor risk of the signed `risk_factors`, using the
  profile's weights, or a rounding puts it into another friction category.
- `e_trust` is above `e_base` × (1 − `friction`), or `tier` is above what `e_trust`,
  risk and generation allow. Lower values pass, because a zone may set other limits.
- `e_base` is above the ceiling of the generation.
- a `success` has an `action_risk` above the trust that the agent had before the act, or
  above the larger `e_trust` recorded before and after it.
- `GENESIS` appears after the first record, or the first record is not a `success`.
- a record repeats its predecessor's `record_id`.
- two completed acts carry the same readiness decision. A decision is for one request, and
  the RFC accepts a request once. That the decision stands in `action.details.readiness`
  is the RFC's rule, that it may not come back is this Library's.

The same checks run on the first record when the second one is verified. If the first
record names another profile, the result is `TRAJECTORY_HISTORY_REQUIRED` unless
`predecessor_rules` shows that a whole chain was checked.

Some limits do not show in a record: the Mass Ceiling of the zone and the ceilings for
identity assurance, number of transactions and adversity. This check therefore cannot find
an `e_base` above them. [Standing](#resilience-attestations) applies them.

A profile that declares `enclosure` is refused. In a zone inside another, the risk also
carries the enclosure's exposure, and a record has no place for that.

`state_checked` is false on a result if the profile was not installed. A record names
its evaluation profile only by digest, and the RFC does not say what is in it. This
Library uses the deployment declaration, because that declares the weights. Its digest
must equal `trusted_profile_digest`. The two signed example records of the RFC carry
tier `observer` at a trust of 18, which is below that tier, so they fail this check.

### Checking a whole chain

`InstalledTrajectoryVerifier` checks one record and its predecessor. For the rest it
relies on your resolver. `InstalledTrajectoryChainVerifier(verifier, source)` reads
every record instead. Pass all of them in order:

```python
result = chain_verifier.verify(records, now=now, clock_healthy=True)
```

It applies every rule of this section to every record, always including the numbers
above. It uses the policies that are installed in `verifier`. Your source implements
`resolve_history(expected_context_bytes=..., checked_at=...)` and returns
`AuthenticatedTrajectoryHistory(state_bytes, trusted_keys_bytes, evidence_bytes,
evaluation_profiles, genesis_sponsorship)`. Its state has exactly these members:

| Member | Meaning |
|---|---|
| `checked_at`, `context` | As for one record |
| `head` | The authenticated final head. The links prove all earlier records. |
| `contexts` | The conformance level and profile digest over time: a list of `{from_sequence, trusted_level, trusted_profile_digest}` in order. The last one must equal the installed context. |
| `advancements` | One `advancement` object for each generation step. `started_at` must match the date that the chain itself shows. |
| `migration` | The activation evidence of a migrated first record, or null |
| `checkpoint` | Null, or what an earlier result returned as `checkpoint_bytes` |

`evaluation_profiles` holds every deployment declaration that `contexts` names.

| Reason | Meaning |
|---|---|
| `TRAJECTORY_CHAIN_VERIFIED` | Every record from the first one on is valid |
| `TRAJECTORY_CHAIN_CONTINUED` | Every record from the checkpoint on is valid |
| `TRAJECTORY_CHAIN_HISTORY_REQUIRED` | No usable checkpoint. Pass the chain from its first record. |
| `TRAJECTORY_CHAIN_SPONSORSHIP_REQUIRED` | No sponsorship policy is installed for the first record |
| `TRAJECTORY_CHAIN_INVALID` | A rule is broken. `failed_index` is the position in `records`, or null if no single record is at fault. |
| `TRAJECTORY_CHAIN_UNAVAILABLE` | No healthy clock or no current state, so there is no verdict |

A valid result also has `transaction_count`, `generation_started_at` and
`verification_rules`. The count covers completed actions after the first record.
`generation_started_at` is null after a migration until a step dates the generation.

A long chain need not be read again each time. Keep `checkpoint_bytes` with the
accepted head. Next time, return it as `checkpoint` and pass the records from that
head on, including the head itself. Such a result covers only the records it read:
it cannot see a repeated `record_id` or readiness decision further back, and
`continuity_checked` says nothing about older records. `record_ids` and
`readiness_digests` on each result let you compare them yourself. Check the whole chain again after a signing key is
revoked for the past. There is no way to check only a sample, because one unread
record can hide a break. The state members and the checkpoint are Library formats.

### Moving up a generation

KTP-IDENTITY 8.6 sets three conditions for each step, and all three must hold: a
minimum time, a resilience floor and no CRITICAL violation in the current
generation. A pair of records cannot show them, so the resolver adds `advancement`
to its state for such a record:

| Member | Meaning |
|---|---|
| `generation` | The generation being left |
| `started_at` | When that generation began, as a record timestamp. Never after the predecessor. Generation 0 begins with an ordinary first record. If the predecessor stepped into the generation, it began with the predecessor. |
| `as_of` | The timestamp of the record that makes the step |
| `resilience_score` | The agent's Resilience Score at `as_of`, not at the time of this check |
| `critical_violations` | Count from `started_at` to `as_of`. Must be 0. |

| Step | Minimum days |
|---|---|
| 0 to 1, 1 to 2 | 90 each |
| 2 to 3 | 365 |
| 3 to 4, 4 to 5, 5 to 6 | 180 each |
| 6 to 7 | 2,555 |

The floor is the deployment's to declare. Supply `advancement_profile_bytes` with
`id`, `version`, `formula: "generation-advancement-v1"` and `minimum_resilience`,
seven numbers for steps 0 to 6. Name its digest as `advancement_profile_digest` in
the approved context, as for the sponsorship profiles. The two must match. Zero is a
valid floor. The RFC has no schema field
for it, so this profile is a Library format. Without the profile, without the
evidence, or beyond generation 7, the step is `TRAJECTORY_INVALID`.

A verified step does not settle the agent's new identifier. From generation 3 the
Agent URI contains the generation, while a chain keeps one agent. The RFC does not
say how the two fit together. This verifier checks the record alone, so the record of
such a step can be `TRAJECTORY_VERIFIED`. The Trust Proof checks then refuse a proof
that claims the new generation under the old URI. In practice an agent therefore
stays at generation 2 until the RFC answers.

### The first record

A first record must use action type `GENESIS`. Unless it is an approved migration, it
must also start at generation 0 and have a checked Sponsorship Bond. Without an
installed sponsorship policy the result is `TRAJECTORY_SPONSORSHIP_REQUIRED`.

### Activated migrations

For an activated migrated genesis, `migration` contains exactly `token`,
`checkpoint_digest`, `approved_state` and `activated_at`. The token is the full
signed migration JWS. The other facts must come from authenticated governance,
independent state revalidation and durable one-time lineage activation. The
verifier checks the checkpoint's exact new-genesis bindings and validity at
activation. The fully signed genesis must exist by activation. When the
genesis is the immediate predecessor, the verifier checks its activation
under the original trusted profile and requires the first continuation to be
at or after activation. Older lineage evidence belongs to the resolver. New
archive, profile and revalidation digests use SHA-256 at Levels 1 and 2 and
SHA-384 at Level 3. The historical record keeps its original digest.
The verifier accepts authenticated historical activation after the checkpoint
expires. It rejects a migration without that external evidence. The Library does not implement the migration registry or approve state.

`verify(record_bytes, now=..., clock_healthy=...)` returns sealed integrity/head
evidence, retaining complete record, hashes and trusted state/evidence. It does
not establish an authorized transition, truthful sensors, standing credit or
permission. Inputs are bounded to 262,144 canonical record
bytes for this Library profile. Classical signature checks support the
reference's P-256/P-384 and Ed25519/Ed448 choices; a stronger trusted deployment
still needs its required threshold/hybrid/custody mechanisms.

### Writing a record

Two installed parts write a record: one for the agent, one for the Oracle. Both take an
`InstalledTrajectoryVerifier` with `evaluation_profile_bytes`. It supplies the expected
context and the policies, and its own adapter is not asked. Both raise `ValidationError`
before a key is used if a check fails.

The Oracle checks the complete transition. The agent checks only what it can know: the
link, the identity, its key, the limits and the numbers. It does not check the
sponsorship, the evidence for a generation step, a migration, the permission, the
readiness decision, or whether the predecessor was checked. A proposal is therefore no
sign that the Oracle will accept it.

```python
proposed = proposer.propose(transaction_bytes, now=now, clock_healthy=True)
signed = co_signer.cosign(proposed.body_bytes, proposed.agent_signature,
                          readiness=decision, now=now, clock_healthy=True)
```

`InstalledTrajectoryProposer(verifier, source, signer, algorithm, kid)` builds the body
and signs it for the agent. The transaction is canonical JSON with exactly `record_id`,
`timestamp`, `current_state`, `action`, `velocity` and `migration_checkpoint`. The Library
fills in everything else and calculates `friction` from the Risk Factors. The source
implements `resolve_proposal(expected_context_bytes=..., checked_at=...)`.

`InstalledTrajectoryCoSigner(verifier, source, signer, algorithm, kid, oracle_id)` checks
the agent's signature and repeats every check with the Oracle's own state. The source
implements `resolve_signing(expected_context_bytes=..., body_bytes=...,
agent_signature=..., checked_at=...)`. For both parts, the signer implements
`sign(message, algorithm=..., kid=...)` and returns raw signature bytes.

The sources return `AuthenticatedTrajectoryProposal` and `AuthenticatedTrajectorySigning`.
Their state has these members:

| Member | Agent | Oracle | Meaning |
|---|---|---|---|
| `checked_at`, `context` | yes | yes | As for verification |
| `predecessor`, `predecessor_context`, `head` | yes | yes | The accepted last record, its context and its authenticated head. All null for a first record. |
| `risk_factors` | yes | yes | The five factors at the time of the action. The Oracle uses its own measurement. |
| `position_free` | | yes | `true` only if no record was ever signed or committed at this position. For a migration, also that the old chain was not migrated before. |
| `action_permitted` | | yes | `true` only if your records show that a completed action was permitted and that it has no record yet. The Library compares only with the record before. |
| `migration` | | yes | As for verification. For a new migrated first record, leave out `activated_at`, because the activation comes later. |
| `predecessor_rules`, `advancement` | | when needed | As for verification |

`AuthenticatedTrajectorySigning` also has `genesis_sponsorship`, for the first two
records. The first record has no hash yet, so its `record_hash` is there the digest of
`body_bytes`.

A `success` after the first record needs a readiness decision. Pass the result of
`InstalledReadinessDecisionVerifier`, and put the same signed decision into
`action.details.readiness`. The decision must be for this agent and deployment, for a
demand equal to `action_risk`, and valid at the time of the action. A refused action may
leave it out. The Library does not compare `action_type` and `target` with the request.

The finished record repeats the body several times, mostly encoded, and may have at most
262,144 bytes. Both parts refuse a body that is too long for that before they sign, so a
body has room for about 47,000 bytes. After its key is used, the Oracle only checks its own
signature. No source can then refuse a record that already exists.

**A signed record is not yet part of the history.** The reason is
`TRAJECTORY_SIGNED_UNANCHORED`. Your product must first anchor `head_bytes` as the only
head at this position, durably. If that fails, recover the record you signed. Never sign
the position again. Store `verification_rules` with the accepted head.

These cases are refused:

- A deployment that declares `oracle_consensus` or `emergency_policy`. An Oracle mesh
  needs commit evidence, which this Library does not check.
- A generation that the agent's identifier cannot carry. This includes every step from
  generation 2 to 3, as explained above.
- A profile that declares `enclosure`, as explained [above](#numbers-that-cannot-be-true).
- A key of the agent that has ended since the act.
- An Oracle with the same name as the agent.
- A person, because the RFC defines this record for agents.

`assurance` is `classical_signature_only`: threshold and hybrid signatures and key custody
are not covered. If a source raises `TrajectoryStateUnavailable`, so does the call.

### Resilience attestations

An attestation is the Oracle's signed proof that an agent did well under stress. It
earns credit in the Resilience Score, which feeds base trust.

```python
issued = issuer.issue(chain, record_hash, now=now, clock_healthy=True)
history = history_verifier.verify(attestations, chains=(chain,), now=now, clock_healthy=True)
standing = standing_verifier.evaluate(evidence, roots=roots, actual_operation=operation,
                                      evaluated_at=now, history=history)
```

`InstalledResilienceAttestationIssuer(expected_context_bytes, evaluation_profile_bytes,
source, signer, algorithm, kid, oracle_id)` attests one act of a
[verified chain](#checking-a-whole-chain). `evaluation_profile_bytes` is the deployment
declaration that the context names. One that declares `oracle_consensus` or
`emergency_policy` is refused, as for co-signing. The issuer copies
the agent, friction and risk from the record. A record counts risk from 0 to 100, an
attestation from 0 to 1, so the Library divides by 100. The source implements
`resolve_facts(expected_context_bytes=..., record_hash=..., checked_at=...)` and returns
`AuthenticatedResilienceFacts` with these members:

| Member | Meaning |
|---|---|
| `checked_at`, `context`, `record_hash` | As asked |
| `attestation_id` | A new identifier |
| `friction_measured` | `true` only if all five Risk Factors were measured. The value 1 that stands in for a missing measurement is no achievement. |
| `zone_wide` | `true` only if the whole zone was under this stress. Needed for a crisis (friction of 0.9 or more). |
| `dormancy_verified` | `true` only if the agent entered Adaptive Dormancy correctly. Needed for a refused act. |
| `already_attested` | `false` only if this record has no attestation yet |

A completed act earns an attestation above a friction of 0.3. A refused act earns one from
0.5 on, as `graceful_degrade`. A first record earns none. The RFC also mentions recovery,
but has no outcome value for it, so an attestation of a recovery is refused.

`InstalledResilienceHistoryVerifier(expected_context_bytes, source)` checks each
attestation against its record and calculates the score. An attestation is never older than
the Oracle's signature on its record, and the agent cannot sign it. One act earns credit
once. Its
source implements `resolve_history(expected_context_bytes=..., checked_at=...)` and returns
`AuthenticatedResilienceState` with `checked_at`, `context`, the current `head` of the
chain and `corrections`. A correction has `attestation_id`, `authority`, `reason` and
`recorded_at`. It takes an attestation out of the score. List every correction: the Library
cannot know of one that is missing.

`chains` holds one full chain result, followed by the results that continued it. Each must
have started from the `checkpoint_bytes` of the one before, and no record ID or readiness
decision may appear twice in them. Keep the results in memory, so that only new records need
checking after each act. `continuity_checked` on the history is true only if it is true on
every one of them.

| Reason | Meaning |
|---|---|
| `RESILIENCE_HISTORY_VERIFIED` | Every attestation is valid |
| `RESILIENCE_HISTORY_INCOMPLETE` | The chain results do not reach from the first record to the current head |
| `RESILIENCE_HISTORY_INVALID` | An attestation, chain or correction is invalid. `failed_index` names the attestation, or is null. |
| `RESILIENCE_HISTORY_UNAVAILABLE` | No healthy clock or no current state, so there is no verdict |

Pass the history to `InstalledStandingVerifier.evaluate`. The Resilience Score, the
exposure to adversity and the number of transactions then come from the agent's own
records. The standing provider must leave out `resilience_history` and
`trajectory_length` and give `trajectory_head`, the hash of the current last record. The
history must be of the same second, agent, generation, deployment and zone. An admitted
foreign agent has its records in its home zone, so its history is refused here.

`history` is optional. Without it, standing uses the acts and the count that the provider
vouches for, as before, and `agent_history` on the result is null.

### The total of a long history

A provider that vouches for the acts can also vouch for what they add up to. Then a
decision about an agent with thousands of acts reads none of them:

```python
total = add_software_resilience(SoftwareResilienceTotal(), first_acts)
total = add_software_resilience(total, later_acts)
```

`software_resilience_act` writes the attestation of one act that succeeded, or returns
null for one under normal conditions. The sum is exact, so the order of the acts and the
moments in between change nothing. Install the standing verifier with
`accept_resilience_total=True`, and give `total.record()` as `resilience_total` in the
place of `resilience_history`. The result has the total in `resilience_total`.

If you keep acts from two places apart, `total.plus(other)` is the total of all of them.

The numbers of a total have at most 34 digits, and a sum that needs more is refused. The
acts that `software_resilience_act` writes never need so many. It rounds a risk down to
twelve decimal places, and needs the `v3-proofs` extra.

A list shows that no act is in it twice. A total cannot show that, so its keeper has to
refuse an attestation that it already has. After a correction, add up the remaining acts
again.

The signature format is this Library's: compact JWS with type
`ktp-resilience-attestation-v1` over all fields except `oracle_signature`. So are the rules
that `transaction_ref` is the final record hash and that an act without risk is no exposure
to adversity.

The tagged signature tests exercise the two Level 2 records under the
v3 five-factor definition. Lifecycle tests use separate test signing keys
and model the resolver's authenticated snapshots. See the
[coverage inventory](traceability/ktp-v3-suite-inventory.md) for pending
deployment evidence and RFC helper differences.

## Software inputs and consequential effects

The installed software verifier requires JSON numbers for the calibrated
demand, capacity and ratio inputs. A conservative estimate requires an
explicit profile declaration. `SoftwareInputError` is a `ValidationError`
with `undefined_classes` for recording the rejected inputs. An invalid
assessment may also report undefined classes without raising an exception.

`InstalledConsequentialEvidenceVerifier.reconcile` consumes a tuple of
verified observations and the same `actual_operation`,
`consumption_decision_bytes` and `evaluated_at` used for evaluation.
The provider supplies the complete authenticated inventory. Conflicting,
missing, stale or mixed evidence yields `unknown`. A target disposition can
refine an authenticated dispatch. This summary grants no release or retry.
The budget verifier separately checks the original non-dispatch evidence,
reservation and protected interval. The host owns atomic reservation,
dispatch, observation and durable recovery.

## Human-origin eligibility

`InstalledHumanEligibilityVerifier(deployment_profile_bytes, human_profile_bytes,
adapter, conformance_level, receiving_zone, purpose_id)` installs an exact
`human_policy` binding to a separately approved profile. Missing binding rejects;
it does not select legacy human scoring. The resolver independently authenticates
the actual human/session, actor classification, approved criterion meaning and
registry, grants/delegation, current status and durable correction epoch/maps.
Candidate labels cannot select a human or software execution path.

`resolve` receives the immutable profiles and canonical operation, trusted check
time/level, receiving zone and purpose, without candidate evidence claims.
It returns `AuthenticatedHumanContext(actual_request_bytes, context_bytes,
evidence_bytes)`. The context is the RFC reference's complete `TrustedContext`:
principal/actor/type, authentication digest, profile/version floor and registry,
state epoch/check time/status and active evidence/grant/delegation ID-to-complete-
digest maps. Constructing those fields proves none of their real-world facts.

`evaluate(claims_bytes, actual_operation=..., evaluated_at=...,
clock_healthy=...)` consumes a closed canonical object with `evidence`, `grants`
and `delegations` arrays. It binds principal, actor, request, operation, exact
zone/resource/parameters/purpose and current state, then applies the RFC's
qualification and direct-delegation checks. An active but unsatisfied assessment
does not qualify. Corrected content remains unusable until its active digest
and epoch are updated. A delegation cannot outlive or widen its source grant.
Rejected claims remain untrusted review context, never authoritative evidence.

The result retains the complete unsigned decision body and trusted evidence.
It is personal information, not a human JWT, capacity value or permission.
Registry authentication, meaningful independent assessment and review,
correction propagation, lawful purpose/access and retention are source/product
responsibilities; a digest cannot detect forbidden ranking hidden in criteria.

`InstalledNativeEvaluationVerifier` runs this check inside every evaluation.
KTP-ENFORCE, Enforcement Flow, denies a person's request when no human policy is
installed. The evaluator therefore decides who made the request before it looks at
the result:

| Requester (`subject` of the operation) | What happens |
|---|---|
| The acting agent itself | Software, because its own proof says so. No human policy is needed. |
| An identity listed in `software_requesters` | Software. The deployment vouches for it. |
| Anything else, `person:` included | A person. `human_verifier` and `human_claims_bytes` are required. |

List a scheduler, a pipeline or another agent in `software_requesters` only after
authenticating it. KTP-CORE asks for an authenticated principal type, "not a
request label", so the form of an Agent URI is not enough. A `person:` identity is
refused there. An unidentified requester counts as a
person, because KTP-CORE 6.8 forbids an unknown input from leading to permission.

| Reason | Meaning |
|---|---|
| `HUMAN_POLICY_REQUIRED` | A person asked and no human policy is installed. |
| `HUMAN_CLAIMS_REQUIRED` | The caller sent no eligibility claims. |
| `HUMAN_INELIGIBLE`, `HUMAN_INVALID`, `HUMAN_UNAVAILABLE` | The check did not establish eligibility. |
| `HUMAN_EXECUTOR_ADAPTER_REQUIRED` | A person, not an agent, would act. See below. |

Each of these stops the action. An eligible person adds a condition and nothing
else: the result can expire sooner, but supervision and ceilings stay the same, and
the agent still needs its own proof, readiness and grants. The software commit
conditions carry digests of the eligibility decision and its context, never the
personal records. `revalidate_existing` asks again with the same claims unless the
caller sends newer ones. `InstalledSoftwareCheckpointVerifier.evaluate` and
`InstalledConsequentialReleaseVerifier.evaluate` accept the same
`human_claims_bytes`, for a delegation or a record that was replaced.

This replaces `combine_human_origin` and `HumanOriginEvaluationResult`, which are
removed. They let a caller skip the check. Install the policy as `human_verifier`,
send the claims with `verify`, and read the outcome from `result.human`.

Direct human execution still requires the RFC's separately reviewed human
authorization/capacity adapter. This Library does not synthesize software
generation, model, tier or E values for that route. An eligible unsigned body
alone cannot enable it; network use must authenticate the complete body and
bind the actual request/proof through that reviewed adapter. The existing
experimental person-subject proof-shape fixtures are not such an adapter.

## Remaining release gates

The source adapters in the integration tests are explicitly fixtures. Real
instrument/event source adapters and fencing, production source profiles,
reviewed direct-human execution/capacity, privacy storage/disposition, nested ingress and consuming-service
authorization still require their documented contracts and evidence.
The number rule below is a library choice that a future Core release may
replace. The final RFC tag, public API cutover, migration and release
verification remain outstanding. See the
[release-readiness audit](plans/2026-10-28-v3-release-readiness.md).

## Exact standing arithmetic

Installed standing passes the selected root's exact ratio into native base composition. `NativeBaseTrust.raw_base` is a `Fraction`; weighting and ceilings precede conversion of `base_trust` to a finite Decimal. The root's display score is diagnostic. A repeating raw value that becomes finite after a ceiling stays exact; a nonterminating effective standing is rounded down at twelve decimal places, and `raw_base` keeps the exact ratio.

## Numbers carried by a proof

Core v3.0.0 limitation L23 states that a digested or compared number has no
single written form yet. `wire_precision` fills that gap with a **library rule,
not an RFC requirement**:

- Core keeps exact arithmetic. Rounding happens when a proof, request demand or
  Decision Geometry record is written.
- Derived numbers carry twelve decimal places, rounded toward restriction:
  `e_base` and `e_trust` down, factor stress, `r` and demand up.
- `r` covers the exact risk and the weighted written stress. `e_trust` is
  derived from the written `e_base` and `r`, so recomputing from the proof never
  yields less trust than the proof claims.
- A declared ceiling or demand keeps its authenticated value whenever that value
  has an exact JSON spelling.
- Decision Geometry compares the written demand and trust. An action within
  about 1e-12 of its boundary is therefore refused.

An implementation that rounds differently can produce different proof bytes for
the same evidence. That is the interoperability question L23 leaves to Core.

## Erasure receipt accounting

`v3.privacy_erasure.InstalledErasureReceiptVerifier` checks the exact RFC erasure
receipt against an independently authenticated current inventory. Install a JCS
lookup context containing exactly `receipt_id`, `request_digest`,
`subject_scope_digest`, `privacy_policy_digest` and `conformance_level`.
This context is a Library adapter contract, not an additional RFC wire format.

The resolver receives only `expected_context_bytes` and `checked_at`. It returns
`AuthenticatedErasureContext(state_bytes, evidence_bytes)`. The closed state
contains `context` (the exact installed context), current `checked_at`,
`authenticated_receipt_digest` (the independently authenticated complete receipt)
and `inventory` (the RFC reference's `TrustedErasureInventory` fields).
The resolver must establish approved policy, actual request/scope, complete
copy/key/recipient discovery and concurrent-copy fencing, disposal evidence,
all usable key/wrapping/recovery paths, recipient acknowledgements and complete
retention authority. Constructing the return type does not establish those facts.
The candidate receipt is never passed to this lookup.

`verify(receipt_bytes, now=..., clock_healthy=True)` returns a sealed accounting
result. `ERASURE_ACCOUNTING_VERIFIED` preserves the receipt's verified `pending`,
`partial` or `complete` status and retains the exact receipt and authenticated
source evidence. `complete` is limited to that inventory, scope and cutoff;
it makes no claim about uncontrolled copies or a legal outcome. Approved retained
exceptions keep status partial; `overdue_retention_copy_ids` exposes elapsed
deadlines without granting continued retention. Invalid claims yield
`ERASURE_INVALID`; unavailable current context yields `ERASURE_UNAVAILABLE`.

This path does not delete storage, destroy keys, grant access, clear revocation,
change correction state or authorize an operation. A restored or newly discovered
copy requires current disposition/fencing evidence. Receipt and source metadata
remain purpose-limited personal data. The integration tests explicitly model
authenticated services and do not demonstrate deployed discovery or destruction.

## Encrypted evidence verification and recovery

`v3.privacy_evidence.InstalledPrivacyEvidenceVerifier` installs exact JCS lookup
fields `envelope_id`, `zone_id`, `chain_id`, `purpose_id`,
`privacy_policy_digest`, `issuer_id` and `conformance_level`.
Its archive resolver receives only `expected_context_bytes` and `checked_at`.
It returns `AuthenticatedPrivacyArchive(state_bytes, trusted_keys_bytes,
evidence_bytes)`. The closed state has the exact installed `context`, current
`checked_at` and independent `anchor` containing `sequence`, `previous_hash`
and `record_hash`. Registry keys use the shared native JWK contract, with the
`ktp-privacy-evidence-v1` purpose, issuer/zone, current revocation status and
creation-time key validity interval.

The source must establish current approved policy, actual archive position and
trustworthy key/role history. Candidate metadata cannot select the anchor.
The Library checks the unchanged RFC envelope schema, complete JCS signed body,
completed-envelope hash, predecessor/genesis shape, exact expected scope and
classical cryptographic floor. Success is explicitly
`PRIVACY_OUTER_INTEGRITY_ONLY`, retaining the original envelope and source
evidence. This can remain valid after a deletion deadline; it grants no right
to retain ciphertext or recover its content. Threshold/hybrid profiles and
archive consensus remain separate required deployment contracts.

`InstalledPrivacyEvidenceReader(verifier, access_adapter).open(...)` additionally
requires the complete actual operation descriptor and a healthy current clock.
It freshly verifies the archive, refuses recovery at or after `delete_after`,
then calls `authorize_and_resolve_key` with the installed archive context,
canonical operation bytes, verified envelope bytes/hash and current time.
The access service must authenticate and authorize the actual principal/actor,
purpose, operation and resource, enforce current correction/erasure state, and
resolve the exact surviving data key through approved custody and wrapping paths.
It returns `AuthenticatedPrivacyAccess(context_bytes, data_key, evidence_bytes)`.
Its closed context contains the exact installed `context`, actual `operation`,
`record_hash`, `key_ref`, current `checked_at` and an `expires_at` no later than
the signed deletion deadline. These are authenticated service outputs, not
candidate declarations or a Library authorization decision.

AES-256-GCM checks the original RFC associated data and recovers exact bytes.
The result is `PRIVACY_BYTES_RECOVERED_UNREVIEWED`; original evidence formats,
signatures, factual validity and current authority still require their own
checks. Wrong keys or tags return no plaintext. Data keys are not retained in
results, and key/plaintext fields are omitted from generated representations.
This is not secure memory zeroization. Key custody, authorized access, retention,
restoration and actual destruction remain source obligations. The issuer below
creates new envelopes separately from archive verification and authorized reads.

## Producing encrypted evidence

`v3.privacy_issuance.InstalledPrivacyEvidenceIssuer` installs the same archive
lookup context, an ingest source, a signing adapter and a key-storage adapter.
`issue(plaintext, actual_operation=..., now=..., clock_healthy=True)` accepts
1–65,536 exact bytes; the completed envelope is bounded to 262,144 bytes, matching
the verifier. These are Library resource limits, not universal RFC limits.

The ingest source receives only `expected_context_bytes`, canonical actual
`operation_bytes` and `checked_at`. It returns
`AuthenticatedPrivacyIngest(state_bytes, trusted_keys_bytes, evidence_bytes)`.
The closed state contains exact `context`, actual `operation`, current
`checked_at`, independently authenticated `plaintext_digest`, approved
`metadata`, `kid` and `algorithm`. The digest is SHA-256 at Levels 1/2 and
SHA-384 at Level 3, over the exact original bytes. Metadata has exactly the RFC
seal helper's ten fields: envelope/zone/chain/position/predecessor, purpose,
privacy-policy digest, creation/deletion times and issuer. Creation is current;
the approved policy must independently justify the retention deadline.

This source must authenticate permission to ingest these actual bytes, permitted
source/purpose/recipients and correction/retention state. It owns reservation,
predecessor selection and concurrent append fencing. The plaintext and its
candidate digest are not supplied to the source callback. Its output must
reflect the independently authenticated invocation, not echo candidate claims.

The Library generates a fresh 256-bit data key, 96-bit nonce and opaque key
reference per attempt, then applies the exact RFC AES-GCM associated data and
complete JCS signing body. The signing adapter's
`sign(signing_input, algorithm=..., kid=...)` returns raw JWS signature bytes;
private signing keys stay with that adapter. The Library verifies the completed
signature/hash and role/issuer/zone/strength before asking for key storage.

`key_storage.store(data_key, context_bytes=...)` must durably protect the exact
data key and return `AuthenticatedPrivacyKeyStorage(context_bytes,
evidence_bytes)`. The exact canonical custody context binds installed context,
operation, approved metadata, original-byte digest, completed `record_hash`,
`key_ref`, nonce, generated-key digest and current time. Acknowledging a different
key or binding fails issuance. Adapters must not log raw keys. Source and custody
evidence can identify personal data and must remain protected under the policy.

The sealed result is explicitly `PRIVACY_ENVELOPE_SIGNED_UNANCHORED`. It retains
the completed encrypted envelope and authenticated source/custody evidence,
without returning the raw key or original plaintext. Its local computed hash
does not establish an independent archive anchor. The consuming archive service
must durably append under its reservation, establish consensus/anchoring and
then use the installed verifier. Commit failures, uncertain storage outcomes,
orphan-key cleanup, retries, uniqueness, lawful retention and destruction remain
product responsibilities. No receipt, zeroization or original-evidence truth is
established by issuance.

## Nested ingress and current topology

`v3.ingress.InstalledIngressVerifier` installs exact JCS `context_bytes`,
`receipt_profile_bytes`, a topology/session source and receipt verifier.
The closed context binds `subject`, `issuing_zone`, `receiving_zone`, `receipt_profile_id`,
`receipt_profile_digest` and `conformance_level`. The named profile contains
`id`, positive integer `version`, and `link_digest_algorithm` (`sha256` or
`sha384`, with SHA-384 required at Level 3); its other fields describe the
installed receipt encoding, signing preimage, key requirements and link preimage.
The RFC proposal specifies the bindings, but does not yet supply interoperable
receipt signing/link encoding and crypto vectors. There is no default wire
profile here. The test adapter's JCS/Ed25519 format is explicitly unsafe test
material, not an additional standard or production profile.

The source receives only installed `context_bytes` and `evaluated_at`. It returns
`AuthenticatedIngressContext(state_bytes, evidence_bytes)`. The closed state
contains the exact installed `context`, current `checked_at`, `topology` and
`session`. Topology contains `epoch` and outermost-first `rings`; each ring has
`zone_id`, `enforcement_class` (`green`, `cyan`, `blue`, `deep_blue`),
`enclosure_reach`, `registry_enclosure_reach` and current authorized `oracle_kids`.
Session contains the actual authenticated `sub`, possession-verified `cnf_jkt`,
fresh `admission_id` and `expires_at`. These are Library adapter contracts, not
proposed RFC wire fields. The source must independently authenticate governance,
current topology/epoch, profile and registry declarations, Oracle roles/status,
the actual admission and possession of its key. Matching strings or constructing
the return type establishes none of those facts.

The Library requires one through six distinct rings, nondecreasing enforcement
class, positive declared and registry enclosure reach for every inner ring,
and a final ring matching the receiver. Depth comes from that topology. Depth
zero requires an absent path; positive depth requires exactly that many receipts.
Each closed receipt must bind its actual issuing Oracle, next inward audience,
subject, possession key, admission, current epoch, valid times and previous
complete receipt. An unavailable Oracle never shortens the required ancestry.

The receipt adapter's `verify(receipt_bytes, context_bytes=...,
authenticated_state_bytes=..., receipt_profile_bytes=..., evaluated_at=...)`
must authenticate the signature over every other receipt field, current key
role/revocation and selected profile strength. It returns
`AuthenticatedIngressReceipt(receipt_bytes, receipt_digest, evidence_bytes)`;
the exact receipt and profile-defined complete-receipt digest are retained.
The Library checks every next `prev` against that authenticated digest.

`InstalledProofVerifier(..., ingress_policy=...)` uses this current assessment at
stage 7. Its sealed `ProofVerificationResult.ingress_verification` retains the
exact proof payload, current topology/session evidence, receipt evidence and
earliest proof/session/receipt expiry. Authenticated depth must also match the
installed proof context; a topology change requires policy reconciliation,
never an implicit shortening. A bare boolean receipt callback is admitted only
in the explicitly selected fixture mode; native positive-depth use fails at
`TP_INGRESS` without the installed policy. Existing request/readiness results
retain the complete proof result for consuming-service fencing.

The proof's Oracle/`ktp.zone` belongs to `issuing_zone`; the receipt ancestry
and its final audience belong to `receiving_zone`. These can differ at ingress.
When installing `ingress_policy`, the proof verifier's installed context must
explicitly include `receiving_zone` as well as the existing issuing `zone`.
Both are compared with the ingress policy; neither is inferred from the path.
This does not change native wire claims or key/root issuing-zone checks.
`TP_CLEAR` remains a prerequisite result. In particular, the readiness sidecar's
local-proof scope requirement still applies before native protected evaluation.

Ingress remains a prerequisite. Physical/network containment, all route
enforcement, durable admission/replay state, current enclosure-risk aggregation,
degraded resident policy and outward confidential egress shaping remain distinct
requirements. The source snapshot has sixteen boundary cases; the crypto and
binding tests here do not execute the heat/egress cases or certify a gateway.

## Enclosure risk in the native Core

The selected `reference-floor-v1` enclosure profile implements PR #160's
informative form exactly: `H = max(a × P, G)` and
`R = L + w × max(0, H - L)`. `L` is the contemporaneous local five-factor
assessment, `P` the authenticated enclosure risk, `G` the receiving gateway's
own reading and `w` the declared reach. Across equal enforcement classes `a`
is exactly one; across a class step it is the selected attenuation parameter.
This is an explicit supported profile, not a universal normative formula.

The pure `EnclosureInputs`/`apply_enclosure_risk` API preserves the original
five-factor assessment through `risk.enclosure_projection.local` and exposes
`local_measured_risk`/`local_decision_risk`. It never adds a sixth weighted
factor, discounts Base Trust, or applies the domain twice. At depth zero the
domain is disabled and accepts no Wild enclosure reading. Missing required
enclosure or gateway readings preserve unknown measured risk and add undefined
term evidence, with a separate restrictive decision risk of one. Missing local
measurements also remain unknown. Measured calm never discounts local risk;
the surcharge can recede as current enclosure heat recedes.

`InstalledEnclosureVerifier(deployment_profile_bytes, profile_bytes, source,
algorithm)` selects an immutable Library profile with exactly `id`, `version`,
`formula`, `zone_id`, `depth`, `reach`, `attenuation_per_class_step` and
`overlap_policy_id`. This is an adapter configuration, not a new RFC wire field.
The source receives those installed bytes, canonical actual `operation_bytes`
and `evaluated_at`, never candidate risk scores. It returns
`AuthenticatedEnclosureEvidence(body_bytes, evidence_bytes)`. The closed body
binds `deployment_digest`, `operation_digest`, `profile_digest`, current
`checked_at`, `zone_id`, `depth`, `topology_epoch`, `zone_class`,
`enclosure_class`, `enclosure_zone`, `registry_reach`,
`signed_enclosure_risk`, `gateway_risk` and `expires_at`.

The source must authenticate current authorized topology and declared reach,
actual signed enclosure evidence/current issuer role, independently normalized
gateway observations, freshness, overlap handling and absence of protected-inner
telemetry feedback. A null reading declares missing evidence, not calm. An
unavailable source cannot supply a measurement or silently disable the profile.
Returned classes must be nondecreasing inward, and inner reach must be positive
in both profile and registry. The Library checks these bindings and retains
the full authenticated body/source evidence in a sealed assessment.

A deployment that declares `enclosure` must select a profile at depth one or
more with the same `reach` and `attenuation_per_class_step`, and a nested
profile requires that declaration. `NativeCoreContext` rejects a mismatch, the
native evaluator refuses a top-level proof policy for such a deployment, and
person claims fail closed because that path has no enclosure input.
The evaluator checks both directions: a proof policy with `ring_depth` above zero
requires the declaration, and a depth-zero policy refuses one.

Select the same `enclosure_profile_bytes` in `NativeCoreContext`, then pass the
sealed assessment to `project_classified_native_core(..., enclosure=...)`.
After clear Soul, the Core requires exact deployment, invocation, time, profile
and current expiry, applies the domain before capacity, and retains the
assessment. Supplying an unselected assessment or omitting a selected one fails.
`NativeCoreClaimsSource` requires symmetric profile/evidence selection, preserves
the enclosure-adjusted R/E, checks the receiving zone and refuses proof expiry
beyond enclosure evidence. Removing the profile from a replacement claims
context cannot remove those requirements. Source/profile and final execution
fencing must remain current for every resident-agent evaluation, not just ingress.

## Fresh enclosure-measured egress

`v3.egress.InstalledEgressProjector` implements the selected
`fresh-enclosure-proof-v1` disclosure route. It takes an immutable disclosure
profile, current disclosure source, complete incoming proof verifier and a typed
`NativeCoreClaimsSource` for a freshly evaluated enclosure. At the outermost
ring, the new Core is measured in that same ring. This route creates a new
enclosure Oracle assertion; it does not rewrite an old signature or implement
the illustrative NZ12 object mutation as a new wire contract.

The profile binds exactly `id`, `version`, `mode`, `subject`, `source_zone`,
`measurement_zone`, `audience` and `digest_algorithm`. The last selects SHA-256
or SHA-384 for source-evidence bindings; it does not select or claim a stronger
signature/conformance profile. The incoming verifier must bind the actual
departing ring as its receiver; its Oracle issuing zone remains independently
configured. `evaluate(incoming_compact, evaluated_at=..., clock_healthy=True)`
first rechecks the complete input proof, including current roots and ingress.

The disclosure source receives only installed `profile_bytes` and
`evaluated_at`, and returns `AuthenticatedEgressEvidence(state_bytes,
evidence_bytes)`. The closed state binds `profile_digest`, exact complete
`incoming_proof_digest`, exact complete `outward_claims_digest`, current
`checked_at`, `topology_epoch`, outermost-first `ancestry` and `expires_at`.
The service must independently authenticate the actual departure/recipient,
current governance/topology and approval of the entire outward payload,
including standing/root and identity metadata. No candidate proof or payload
is passed to that resolver. Constructing the return type grants no authority.

The Library compares ancestry and epoch with current incoming ingress evidence,
requires the direct enclosure as measurement zone, and checks that a nested
measurement ring has its own current enclosure assessment at the same epoch,
depth and direct-parent relationship. An identically valued flat Core cannot
replace that assessment. The fresh Core supplies all R/E/context values, and
this route omits optional velocity, volatility, quorum and resilience telemetry
and extensions. Any outward receipts must be an outermost prefix of permitted
enclosures; the departing ring's own receipt and inner receipts cannot survive.
The output must have a fresh assertion identity, exact subject/recipient, and
expiry no later than incoming proof/ingress and disclosure evidence. A known
incoming veto cannot become clear.

The sealed `EgressClaims` retains incoming verification, outward Core and
authenticated disclosure evidence. Pass it as the claim source to the existing
`InstalledProofIssuer`, with the enclosure's signing adapter and complete
outward verifier. The issuer rechecks the completed new signature and current
root/ingress policy. The original compact proof remains untouched. This is
claim production, never movement permission or acceptance of foreign standing
for execution. Actual exit authorization, federation admission, recipient
access, audit/log exports, ongoing state fencing and disclosure side channels
remain product responsibilities. Other egress wire/profile routes still need
their own reviewed contracts.

`minimize_confidential_exit_summary` creates a new unsigned derivative containing
only present, safe integer `actions_total`, `actions_allowed`, `actions_vetoed`,
`soul_vetoes` and `attestations_earned`. It omits R/E statistics, tier history,
veto rates and unknown fields. It neither edits an original signed attestation
nor authenticates the retained counts. Those counts can still be personal or
sensitive data; disclosure approval and a newly authenticated attestation are
required before external use. No universal Exit Attestation wire format is
introduced by this helper.

## Declared adjudication gates

`v3.adjudication.InstalledAdjudicationVerifier` implements the token binding and
declared-gate portion of proposed Core L11. This checkpoint does not implement
per-rail supervision increments/releases or the complete importance/supplied-input
composition contract. Those remain explicit work in the release-set audit.

Install immutable deployment bytes, adjudication `profile_bytes`, approved
`external_schema_bytes`, a current-context source and a token verifier. The
closed profile binds `id`, `version`, `gate_id`, `gate_required`, `issuer`,
`zone_id`, `external_schema_id`, `external_schema_digest` and `token_profile_id`.
`gate_required` is authenticated installed policy, never a requester flag.
The external JSON Schema is checked and pinned, not evaluated for normative
adequacy. Its issuer/schema approval and the profile's applicability must be
established before installation and rechecked by the context source. Changing
this configuration requires the deployment's evaluation-policy/version process;
these fields are a Library adapter contract, not additional RFC wire claims.

The source receives installed deployment/profile/schema bytes, canonical actual
`operation_bytes` and `evaluated_at`, without the candidate token. It returns
`AuthenticatedAdjudicationContext(state_bytes, evidence_bytes)`. The closed
state contains `deployment_digest`, `operation_digest`, `profile_digest`, current
`checked_at`, actual `actor`, whole `action_digest`, possession-verified
`cnf_jkt`, current `grant_digest`, `evidence_digest`, `zone_id`,
`topology_epoch` and `expires_at`. It must authenticate actual whole-action and
possession scope, grant/evidence versions and current topology, not echo claims.

The adapter verifies the complete token JWS under the explicitly named installed
crypto/key-role profile and returns `AuthenticatedAdjudicationPayload` with
exact canonical `payload_bytes`, opaque `evidence_bytes`, actual verified
`key_id` and its authenticated `issuer`. The Library applies the unchanged
proposal schema and checks exact issuer, actor/action/possession/grant/evidence/
zone/epoch binding and integer `iat <= now < exp`. If payload `kid` is present,
it must match the verified key. Malformed, invalidly signed, expired, corrected
or misbound tokens are `ADJ_ABSENT`; unavailable current source state, or state of
another topology than the ambient policy reports, is `ADJ_UNAVAILABLE`. Neither result invents a measurement or an additional gate.
Favorable and unfavorable assessments retain exact authenticated evidence,
original token bytes and the verified key ID/issuer for audit and current-key
fencing. They are bounded by token and source expiry and contain no capacity
or score. Retaining/exporting those records remains subject to the installed
data policy.

Select this verifier with `InstalledNativeEvaluationVerifier(...,
adjudication_verifier=...)`, then supply `adjudication_token` to `verify`.
Deployment and receiving-zone policies must agree. Existing proof, geometry,
veto and readiness failures stop before token use. After those prerequisites,
a declared unsatisfied gate yields `ADJ_GATE_UNSATISFIED`, retaining the original
measured geometry, supervision floor and constraints. A favorable verdict only
satisfies that gate and can shorten expiry; it does not improve the measured
result. With no required gate, an absent/unavailable token leaves the no-norm
result unchanged. Consumers must check the complete result reason; a supervision
floor alone is never execution permission. The assessment is retained in
`NativeEvaluationResult.adjudication`.

The source token schema retains its published draft `$id` (under `/v2/`) and
SHA-256 payload bindings unchanged. Stronger profiles and a final interoperable
token JOSE profile remain explicit reconciliation work. The test Ed25519/JWS
profile is unsafe fixture material, not a new wire standard. Unexpected provider
failures propagate without a successful evaluation. Complete coverage of all 23
source-vector semantics is not claimed.

Multiple declared gates use the explicit immutable `adjudication_verifiers`
tuple and `adjudication_tokens` gate-ID/token pairs. Gate IDs must be unique;
unknown or duplicate candidates and conflicting singular/plural policy forms
are rejected. Omitted tokens leave their required gates unsatisfied. Every
required gate must pass after baseline geometry/readiness checks, and the
result expires at the earliest required gate evidence expiry. The complete
tuple is retained as `NativeEvaluationResult.adjudications`; the singular
`adjudication` field is populated only for the singular policy form.

Token adapters must authenticate the exact declared gate/profile and return
its `profile_digest` in `AuthenticatedAdjudicationPayload`. An issuer match
alone is insufficient when that issuer answers multiple gates. The fixture
binds that digest in its signed protected header; this is an unsafe test
profile, not a new interoperable wire requirement. Deployments must supply
their declared domain separation and authority verification.

### Evidence that supervision took place

KTP-ENFORCE lets an action proceed only after the returned supervision
requirements are satisfied. `v3.supervision_evidence.InstalledSupervisionVerifier`
checks that they were, for one exact action:

| Level | What must be presented |
| --- | --- |
| `stable` | Nothing. |
| `metacognitive` | A `self_check` statement by the acting agent, under the key that the action's proof of possession uses. |
| `assisted` | A `consensus` statement by every participant declared for `assisted`. |
| `regulated` | An `approval` statement by every participant declared for `regulated`. |
| `silent_veto` | Nothing opens it. |

The RFC names these three acts but gives no form for the evidence. **The form
described here is this package's choice**, not a wire format of the RFC.

Install `deployment_profile_bytes`, `profile_bytes`, a `context_source`, a
`statement_adapter` and the digest `algorithm`. The closed profile holds `id`,
`version`, `zone_id`, `deployment_digest`, `participants` (as in the software
evidence profile), `maximum_statement_seconds`, `human_operation`,
`monitoring_scope`, `response_authority` and `conflict_policy_id`. When a person
is a participant, `human_operation` names the act of supervising and
`human_verifier` is required. Otherwise both are `None`/`null`.

`context_source.resolve(deployment_profile_bytes=, profile_bytes=, operation_bytes=,
level=, evaluated_at=)` returns `AuthenticatedSupervisionContext(state_bytes,
evidence_bytes)` or raises `SupervisionUnavailable`. The closed state holds
`deployment_digest`, `profile_digest`, `level`, `checked_at`, `expires_at`,
`participants`, `operation_digest`, `actor`, `cnf_jkt`, `grant_digest` and
`topology_epoch`. `participants` must list exactly those whom the level asks, each
with `authorized: true` and `independent: true`. It is empty for a self-check. The
source applies the conflict policy, so it decides whether the requester may
supervise, and whether the possession key was really proved.

`statement_adapter.verify(raw, participant_id=, deployment_profile_bytes=,
profile_bytes=, authenticated_context_bytes=, evaluated_at=)` checks the signature
and the signer's role. It returns `AuthenticatedSupervisionStatement(payload_bytes,
evidence_bytes, key_id, participant_id, profile_digest)`, or raises
`SupervisionInvalid`. The closed payload holds `kind`, `participant_id`,
`favorable`, `level`, `zone_id`, `iat`, `exp`, `jti`, `operation_digest`, `actor`,
`cnf_jkt`, `grant_digest` and `topology_epoch`. The Library compares every member
with the current state, so an approval of another action, key, grant or topology is
worth nothing.

Install it as `supervision_verifier` on `InstalledNativeEvaluationVerifier` and
pass `supervision_statements`, a tuple of (participant, bytes) pairs, to `verify`.
For persons, pass their eligibility claims as `supervision_human_claims`.
`minimum_supervision` asks for a stricter level than the geometry gives, for
example because a policy of the product wants an approval.

| Reason | Meaning |
| --- | --- |
| `SUPERVISION_POLICY_REQUIRED` | The action needs supervision and no policy is installed. |
| `SUPERVISION_REQUIRED` | A valid statement is missing, or a person is not eligible to supervise. |
| `SUPERVISION_REFUSED` | A participant said no. |
| `SUPERVISION_UNAVAILABLE` | Nobody independent can supervise at this level, or the current facts cannot be read or are of another topology. |

Each of these refusals keeps the level, so the caller knows what to obtain. The
check runs last: a veto, a readiness failure or an adjudication gate is reported
first. The result ends no later than the first statement does.

These rules are also this package's choice, because the RFC is silent:

- **Everyone declared for the level must agree.** One refusal decides, even when
  another statement is missing.
- **Levels do not stand in for each other.** An approval does not answer
  `assisted`, and a consensus does not answer `regulated`.
- **An agent never supervises itself above `metacognitive`.** A level with no
  declared participant stays closed. Two participants may not share a key.
- **`maximum_statement_seconds` limits how long an approval lasts.**
- **A person must be eligible to supervise.** An identifier with the prefix `person:` must
  be declared as `human`. The eligibility is checked for the
  operation `human_operation`, with the person as actor and the parameters `level`,
  `operation` and `parameters` of the action they approve.
- **A self-check is weak evidence.** It shows that the agent looked again, not that
  its answer is right.

`verify` consumes the request ID, so a second `verify` for the same request is a
replay. Work out the level from the geometry first, collect the statements, and
then call `verify` once. `revalidate_existing` asks for the statements again: it
reuses those presented earlier unless new ones are passed, checks them against the
current state, and never lowers the level. An approval that has ended or was
withdrawn therefore stops continuing use.

This check covers what software does. What a person does themself has its own path,
which does not ask for supervision evidence yet.

### Evaluation-scoped supervision rails

`InstalledSupervisionRailVerifier` verifies signed increments and accountable
own-increment releases through a selected external signature/schema adapter.
Its independent current-state source supplies the complete active hold inventory,
bound to exact signed-token digests, deployment, operation, geometry profile and
evaluation time. Omitting a hold fails verification. The semantic adapter record
is an internal Library contract, not a proposed universal RFC wire format.

Each act binds an evaluation ID, actor, whole-action digest, possession key,
grant/evidence digests, zone and topology epoch. Only the original rail and issuer
may release that increment. Invalid releases retain holds. Requested releases
below the environment or increment's original floor clamp to that floor; other
rails retain their holds. Multiple valid releases compose without order effects.
The installed source owns freshness, authority and actual action/session facts.

Native geometry selects the assessment with the internal
`supervision_rail_profile_digest` profile field. Selection requires matching sealed
evidence; evidence cannot be silently added to an unselected profile. The Core
instance, operation, profile, time and decision ID must match. Geometry retains
the underlying environment and non-releasable prior floor, capacity and grant/prior
ceilings. Providers must distinguish retained prior restrictions from the rail's
releasable increment; a previous aggregate supplied as prior remains conservatively
binding. Signed carrier issuance caps expiry to the rail assessment's earliest
supporting expiry. No result authorizes execution. Importance/supplied-input and
full mixed-shape normative composition remain separate implementation work.

### Declared zone boundaries

The composite native deployment schema requires the boundary proposal's exact
five-cell declaration: resources, entitled subject classes, affected outside
classes and review routes, jurisdictions, and authority limits. A profile with
no boundary cannot make a complete v3 conformance claim. Historical partial
component fixtures remain useful arithmetic tests; they do not establish that
claim or exercise a production deployment declaration.

`InstalledBoundaryVerifier` accepts only installed source-authenticated current
facts bound to the deployment and actual operation. The source authenticates
the executing actor's class, resource, affected parties, current zone/epoch,
literal resolution of every declared resource/pattern, and whether the act is
within the declared jurisdiction/authority limits. The Library does not infer
legal authority from prose or interpret an undeclared glob. An enclosing
deployment declaration additionally bounds the complete resolved inner resource
set. Missing or ambiguous affected-party review routes fail verification.

The sealed assessment records denials and every applicable declared review
route. Recording/serving those routes durably remains a Service responsibility.
`project_classified_native_core` requires current allowed boundary evidence when
the deployment declares a boundary, before Soul/standing/risk processing. It
raises with the boundary reason on denial; callers retain the assessment for
the denial record. Claims retain the assessment and cannot change its zone,
omit its declaration or outlive its support.

The native request facade requires the same installed boundary policy for a
declared deployment. After authenticating the actual request, it checks the
boundary before geometry/readiness, retains it as `NativeEvaluationResult.boundary`,
and caps successful result expiry. Positive-depth receivers require an enclosing
boundary and matching retained ingress parent/epoch. Passing the boundary
merely allows ordinary evaluation to continue; it grants no standing or execution
authority by itself. The authenticated source record is an internal adapter
projection, not a universal RFC transport format.

### Repair and re-entry records

`InstalledRepairVerifier` consumes an independently authenticated complete
current inventory of applicable actor/lineage breaches, including inherited
post-breach descendant obligations. Its source owns actual lineage and party
terminators, the required parties (including governing authority where only the
zone is affected), current anchor verification under the current cryptographic
profile, independence from every party at the record date, attendance and harm
declarations. A retired record signature does not invalidate a currently valid
anchor; a lawful disposition does not by itself reopen a reconciliation.
These facts are a typed internal projection, not a new Flight Recorder wire.

`project_reentry` validates the matching breach anchor, parties, terminator's
acknowledgment, explicit residual harm and verifier independence. A declined
party requires a published/followed route and an open right to attend/amend.
Missing or invalid records leave the inventory unreconciled. The selected
reference policy `fractional-reentry-with-additive-unrepaired-raise-v1` computes
the exact ceiling as standing-at-breach times one minus the declared delta,
with the previous lineage delta as a floor and the declared positive raise for
unrepaired harm. It caps delta at one. This is an explicitly selected additive
policy, not a universal RFC formula. Mandatory hard classes include acting
outside a signed decision, withdrawal for cause, misattestation, and seeking
reconciliation without attending; none may declare a delta below one tenth.
No grace period, new sponsor or favorable token substitutes for a record.
The updated PR #172 applies the declared ceiling from the authenticated breach
anchor, before any reconciliation record exists. An unresolved breach still
blocks re-entry; its repair assessment now retains the standing ceiling rather
than presenting it as absent. Every declared entry class must name an act of
the actor. Containment, suspension, quarantine, readiness withdrawal and gate
refusal are zone/gate acts, not entry classes by themselves.

Select the installed repair verifier on `InstalledStandingVerifier` and its
exact `profile_bytes` as `NativeCoreContext.repair_profile_bytes`. Standing
rejects unreconciled re-entry and applies `repair_reentry` to E_base itself,
before risk multiplication. Callers cannot replace that reserved ceiling in
standing evidence. Core/claims reject asymmetric selection, foreign invocation,
zone mismatch or support that expires before the proof. The assessment remains
available at `NativeStandingAssessment.repair`.

The native request facade requires the same deployment's repair verifier.
It checks current re-entry status before geometry/readiness, requires both
numerical standing compliance and the declared applicable repair ceiling in
the accepted proof, and requires a fresh readiness assessment strictly after
the latest reconciliation anchor time. The result retains the assessment as
`NativeEvaluationResult.repair` and cannot outlive it.

This path implements record closure, the re-entry cost and current
readiness/standing enforcement. Ambient breach/capacity/criticality and rule-repair
amendments remain separate work.
Neither an assessment nor a passing test
proves that a real ceremony, attendance, anchoring or durable breach closure
occurred; those are provider/Service responsibilities.

Earned ceiling recovery additionally requires a `ceiling_lift` identity/version/
digest binding in the selected internal repair profile and matching immutable
`ceiling_lift_profile_bytes`. The profile declares its standing-point unit and
ordinary-rail formula. That is `resilience-gain-v1`, described below, or a formula
of the deployment. The RFC gives none.

A formula of the deployment needs an installed `ceiling_lift_adapter.project`.
The current source supplies canonical
ordinary act records and their anchor, lineage, record time, profile digest,
current-anchor verification and ordinary admissibility. It owns those facts and
the ordinary-profile interpretation.

Only admissible, currently verified acts on the same lineage, recorded strictly
after the reconciliation and no later than the evaluation, enter the projector.
Earlier or foreign acts earn nothing; duplicate anchors fail validation. The
empty endpoint must equal the initial re-entry ceiling. Acts are ordered by
record time and anchor; checked prefixes cannot decrease the ceiling or exceed
100. These per-evaluation checks do not prove global formula calibration. The
sealed assessment retains the source records, lift profile and per-breach current
ceilings. Multiple breaches still impose the minimum applicable current ceiling.
The resulting ceiling flows through standing, Core, proof claims and native
request verification; ordinary grants, readiness, vetoes and environmental limits
still apply. A later residual-harm amendment or passage of time alone is not an
earned act. No adapter/profile may be silently selected or omitted.

The Library has one formula of its own, `resilience-gain-v1`. An act then adds as many
points to the ceiling as it adds to the standing: the growth of the resilience
contribution, less the declared peer share. This reads "under the ordinary rail" in
KTP-REPAIR 4.4 in the strict way. Declare it in the lift
profile and install no adapter. In the place of `post_record_acts`, each breach has
`resilience_since_record`: null while there is no reconciliation record, and then the
[total](#the-total-of-a-long-history) `before`, of all acts up to that
record, and `now`. The lift is rounded down. A source that needs the lifted ceiling of
one breach, for example for the standing at a later one, asks `lift_repaired_ceiling`.

The Library then sees no single act. The source answers for the lineage of each act, its
record and the moment that divides `before` from `now`. The Library refuses what no acts
can have led to:

- `now` lacks something from `before`, or grew by more than its new acts can earn.
- The breaches of one lineage differ in `now`.
- `now` is not what the standing is scored from. So the standing verifier needs
  `require_resilience_history=True`. It refuses this formula for foreign agents, because
  their acts add to a standing in another zone.

Resilience adds at most 70 points to a standing, and the same act adds less the more an
agent has already. So an agent that had 70 of them at its record can never lift its ceiling with
this formula, and one that had 60 can lift it by 10 points at most. If your zone wants
another way back, declare a formula of your own.

### Sponsorship admission under unreconciled breach

`InstalledSponsorshipRepairVerifier` checks an independently authenticated bond
opening against the root's complete lineage-summed breach inventory at that
opening. The source authenticates the complete bond or its current anchor,
actual issuer/subject/opening time, the accountable root (the bond's root person or
its terminator, never the sponsoring agent), the published policy, counts by entry
class, and prior blocking history. The Library checks exact deployment, internal policy,
context, complete-instrument/body digests, identity, zone and current snapshot.
Today’s counts are not substituted for the opening-time inventory.

The named internal profile declares an aggregate count limit and stricter
per-entry-class limits/capacities. Aggregate counts cannot exceed the aggregate
limit; hard breaches across all hard classes together cannot exceed one.
Per-class limits cannot exceed declared capacity and hard limits cannot exceed
one. Sponsorship reopens as soon as the current counts are within their limits;
an earlier block stays in the authenticated history and adds no further delay.
These are immutable current checks, not a durable lock manager. Actual
opening and protected reservation of sponsor capital remain Service work.

Select the verifier on `InstalledRootVerifier` and bind its exact profile digest
in the installed root context as `sponsorship_repair_profile_digest`. A selected
policy cannot be omitted. A void opening earns no root credit, and
`RootAssessment.sponsorship_repair` retains its reason/evidence. Proof binding
also enforces the assessment's zone and support expiry, while preserving the
instrument's real end time. Source operational failures propagate.

For native birth, `InstalledTrajectoryVerifier` selects the same profile digest
in its expected context and the installed sponsorship verifier. The independent
trajectory source supplies `AuthenticatedGenesisSponsorship`, binding the actual
signed genesis hash to its complete birth bond and installed identity context.
This must be the bond establishing that genesis, not an unrelated later bond.
The opening must be eligible and the bond must cover the exact birth instant:
`start_time <= birth < end_time`. The same check applies when genesis is the
accepted predecessor of the first ordinary record. The result retains the sealed
assessment as `TrajectoryVerificationResult.genesis_sponsorship`.

A bond valid at birth may have expired or closed today; that alone does not
erase genesis or retained intrinsic standing. Active root credit remains a
separate current-lifecycle check. An authorized migration genesis continues
through its explicit checkpoint/revalidated-state route, rather than opening
another birth bond. For later records, the installed registry/accepted-predecessor
source owns validation of the established genesis and its selected policy floor;
these pairwise checks do not re-walk the entire chain. No birth or root assessment
opens a real bond, mints an identity or authorizes an action.

Draft clarification remains useful for a zero count threshold after blocking:
the literal required recovery is below zero, which nonnegative counts cannot
reach. This implementation retains the block and does not invent an automatic
release; a valid policy amendment or clarified draft can supply that rule.

### Ambient repair accounting primitives

`project_ambient_window` keeps exact rational arrival, stock, utilization and
index values. Each distinct lineage contributes at most its declared share of
effective capacity to arrival; every breach still enters uncapped open stock.
Only authenticated anchored closure weight may reduce stock. Quiet windows,
restarts and a new sponsor have no stock-removal term. The reference bank policy
carries prior excess, adds positive local index excess and permits only explicit
retirement bounded by prior debt and anchored closure credit. A quiet window
alone does not retire anything. This is a declared reference policy, not a
universal bank formula prescribed by the RFC.

Unknown capacity remains unknown, with saturation and the existing assisted
supervision floor; known zero/no-accountable-root capacity forbids consequential
hosting while stock is open. A positive measured index does not independently
veto an action or manufacture a supervision outcome. Enclosing indices can raise
the heard index without changing local arrival, stock or bank. The pure helper's
caller must authenticate that these are enclosing zones; no outward relay or
topology authority is inferred from a tuple of numbers.

`project_repair_capacity` bounds declared capacity by demonstrated eligible
records per equal, contiguous backlogged window. A record inside a repairer's
declared interval remains anchored and may close stock/re-establish what it
re-establishes, but does not demonstrate durable throughput. Hard-record times
advance even for an interval-excluded record, and for one whose anchor is no longer
current: losing a record must not raise a capacity. Same-repairer records at the same
instant require distinct authenticated `anchor_order` values when the interval
matters; record hashes do not supply event order. Duplicate anchors and omitted
window intervals fail validation. Explicit zero or no accountable roots
establishes zero.

A window counts as backlogged when its flag says so, and also when the ledger shows
that a breach was open in it. A flag cannot hide one. A repair record shows it for
its own window, an arrival for the last window, and carried stock for the last two.
`project_repair_capacity` sees the records only; the installed composition adds the
arrivals and the carried stock. The flag remains necessary for a window in which a
breach was open and nothing was repaired. `compose_ambient_ledger` sets it.

When none of the supplied windows held a backlog, the zone's records demonstrate
nothing. KTP-REPAIR, Declared Repair Capacity, does not say what such a zone may
use. This Library uses the declared capacity while no breach is open.
`demonstrated_capacity` stays `None`, so a reader can tell a declared rate from a
proven one. This is a Library choice, not a requirement of the RFC, and it can
change when the RFC settles the question.

The rule looks only at the declared recovery windows. It covers a new zone, and
also a zone that repaired an earlier backlog and then stayed quiet for all of
them: its declaration counts again, even if it once demonstrated less. A zone that
knows its rate to be lower must lower its declaration.

A zone that declares no capacity, or supplies no window, still has unknown
capacity. So has one with a breach open now, unless its windows demonstrate a rate.
That rate is zero if nothing was repaired yet. `open_stock`, and per class
`open_stock_by_class`, is the authenticated stock after current arrivals and
anchored closures, not only what earlier windows carried over. Only a stated zero
lets the declaration stand; a missing value leaves the capacity unknown.

`reference_criticality_valid` evaluates the informative reference condition
`K > 1/(1-sqrt(g))` by exact rational comparison, avoiding rounded square roots.
The deployment owns the normative K declaration and actual reproduction evidence.
These pure functions do not authenticate audit data or execute recovery tiers.
The installed reference composition below consumes them; arithmetic tests alone
do not establish ambient repair conformance or authorize hosting.

The draft's "above one, the stock necessarily grows" statement needs a precise
time-scale interpretation alongside repairer intervals and demonstrated capacity.
Four valid current closures can reduce observed stock even while durable capacity
is two and capped arrival is three. The helpers report actual `stock_change`
separately from `durable_capacity_exceeded`; they do not falsify anchored records
to make those meanings coincide. Both this distinction and the selected bank
policy must remain explicit when composing the final tagged requirements.

### Installed ambient evidence and current use

`InstalledAmbientRepairVerifier` binds an approved reference profile and a
separately pinned normalizer to exact deployment/operation/time/zone scope.
Its source authenticates complete zone-wide lineage counts and actual breach
classes, carried stock/bank, accountable roots, current anchors/order, sustained
backlog and repairer history, inward parent/epoch, reproduction evidence and the
actual operation's consequential classification. Those are Service/provider
facts, not caller-supplied assertions. Declared source signals refer to existing
catalogue inputs; the internal `ambient_repair` feed label adds no catalogue
signal or interoperable wire declaration.

Capacity windows must be complete, contiguous, equal to the declared period and
within their freshness bound. Their final `window_ledger_head` must match the
independently authenticated current `ledger_head`: a newer timestamp cannot hide
new audit entries outside an older stock window. Record classes fix hard/soft
weights; only currently valid anchors close stock, including records excluded
from demonstrated throughput by repairer intervals. The source owns completeness
and the catalogue/entry-class interpretation; this verifier does not implement
an audit chain or consensus.

The state can have a member `running` with the `arrivals` and `records` since the
last whole window ended. KTP-REPAIR changes the open breach stock with every breach
and every anchored record, so without it a finished repair would show only when its
window is over. The running window is one of its own, after the last whole one:

- It begins with the stock and the bank that the last whole window left. Its own
  repairs retire that bank by `retired_excess` and `retired_excess_by_class`.
- It can raise the demonstrated capacity and cannot lower it, because it does not show
  yet how many records it will have. If no whole window held a backlog and this one
  does, what it shows so far is the capacity.
- The arrival of each of the two windows is measured by itself at the capacity of now,
  and the hotter one is reported, with the change of the stock in that same window. The
  RFC takes the arrival over one window, so the two are never added. A new window does
  not begin cold either.
- It can begin a recovery tier. It neither ends one nor keeps one: a tier ends at the
  end of a whole window, if that one and those before it show the predicate.

This too is a choice of this Library. A state without `running` is still valid, and its
stock, bank and pressure mean the same as before. Its recovery can be stricter: a zone or
class without any capacity now counts with a known utilization, as described below.

`compose_ambient_ledger` makes `capacity_windows`, `current`, `prior_hard_times` and
`running` from a plain list: a `LedgerBreach` for every breach that the zone ever had,
with a `LedgerRepair` for each one that is reconciled. A record that has lost its anchor
stays in the list with `current_anchor_verified` false: its breach is open again, and its
repairer had still worked on it. The composer carries the banked excess
from window to window with the same calculation as the verifier. A window retires as
much of the carried excess as its anchored repairs are credited for, and none of its
own. While the capacity is zero or unknown, the index has no value; the excess is
then `K * share * lineages - 1`, the largest that the declaration permits.
`utilization_limit` of a projection has the `share * lineages` in it.

The windows end at multiples of their length since 1970-01-01T00:00:00Z. Windows that
end whenever somebody asks would sort the same breaches anew from second to second,
and an excess could come and go with no event. Recovery history needs the same times.
An amended profile must not change the excess of the past either. Give the profiles
from before as `earlier_profiles`, each with the second from which the next one
counted. A new profile begins with the excess that the old one has shown in that second,
also in the window that was not over yet. From then on everybody measures the last whole
window and the running one by the new profile. If they show a larger excess by
themselves, that one counts. The two are never added, and no window before them counts
again. What the old profile has shown stays until a repair from after the change retires it.

An excess is final only when its window is over. Until then it can fall without a repair
that retires it: another record can show more capacity, and at the end of the window the
oldest one leaves the calculation of the capacity.

The caller answers for the list, and for which anchors are current. The composer takes
up to 65,536 breaches, and its work grows with their number: 6,400 in a year took one to
seven seconds on a laptop if the profile declares `recovery`, and up to two and a half if
not. Many short windows take the longest. Keep the result while neither the list nor the
last whole window has changed. The verifier refuses a state of more than 262,144 bytes.
Some hundred records in the declared windows can reach that, and so can the history of
some hundred recovery windows. For a past window the composer assumes an accountable
root, because each breaching lineage has one that answers for it. If the caller states
none now, that can show a tier that the composer does not carry on.

The normalizer declares its formula, unit, identity/version and digest. Checked
corners require zero heat with no excess/debt, positive heat for positive excess
or bank, and a combined result no lower than either component. An index can be a
ratio such as 4/3, which has no decimal form: an adapter has to round it up. These
checks do not prove global calibration. The assessment retains exact capacity/metrics,
the raw authenticated frame, source evidence and a semantic frame digest. Only
`checked_at` and support expiry are omitted from that semantic digest; changed
ledger, counters, topology, profile or evidence still changes it. Exact ratios
may use the internal bounded `n`/`d` string form; there is no new public wire
precision rule.

One native evaluation needs this assessment twice: for the live core reading, and for
its own gate. It asks the source both times. If both answers are the same bytes, and both
places have the same normalizer object, the calculation runs only once. Its result ends
with that evaluation. So a normalizer has to give the same number for the same question,
and must use nothing else. It is not asked again, so the evaluation would not notice if it
failed or changed its mind in between. What can go away or change belongs to the source.

Select the verifier on `InstalledEnvironmentVerifier` and its exact profile as
`NativeCoreContext.ambient_profile_bytes`. Known pressure can only raise the
adversarial-pressure factor; it cannot repair missing baseline measurements.
Unknown capacity, reproduction or enclosing pressure remains unobservable with
decision stress one, not a fabricated measured value. Core requires matching
policy/invocation/time and current enclosure zone/parent/epoch. Claims cannot
omit the selection, change zone or outlive its support.

Native geometry binds `ambient_repair_profile_digest`, records the current model
and semantic evidence, and respects the RFC's ordered gates and closed reason
vocabulary. Invalid reference criticality or known-zero capacity with open stock
for a consequential act stops at the input gate after the prior gate, using
`INPUT_UNAVAILABLE`; the model retains the detailed cause. A known zero with
proven empty stock contributes no new local heat while its 0/0 utilization stays
undefined; inherited heat and existing bank still apply. This does not grant an
action or erase a prior veto.

`InstalledNativeEvaluationVerifier.ambient_verifier` rechecks the current source,
receiver/topology, pressure and semantic evidence at use. Signed factors and
weighted local-risk bounds must support the current floor. Geometry must carry
the exact current model and profile/frame evidence digests, including an adequate
adversarial-pressure term. A frame match alone cannot excuse lower signed risk
or inflated capacity. The result retains `NativeEvaluationResult.ambient` and
its expiry cannot extend beyond ambient support. Internal `AMBIENT_*` reasons
give precise diagnoses without adding unsupported geometry wire enums.

The selected reference now composes pooled and per-entry-class capacity. Class
throughput partitions globally qualified anchors after the shared repairer
cooldown; changing classes cannot bypass that interval. Complete class capacity,
backlog, stock and debt declarations bind the current frame. Pressure takes the
maximum of the pool and active classes, so healthy pooled throughput cannot hide
a class shortage or outstanding class debt. Explicitly unknown declarations stay
unknown. Pooled and class debt are separate views, never additive stock counts.
This named reference composition is not a universal RFC formula or a claim that
all 41 source cases pass. A zone or class with no backlog in its complete windows and
no open breach uses its declared capacity, as described above. The RFC does not settle this
case, so this is a Library choice. It does not turn the declaration into measured
throughput.

`repair_recovery.project_recovery` now provides a pure exact recovery-tier
projection. It requires the full declared trailing window to leave a tier, with
strict utilization margin and rate bounds, stock at target and zero bank. Who leaves a
tier is then in the worst milder one that this window would not end either. Otherwise
a worse tier would be easier to leave than a milder one, and one more breach could end it.
The RFC does not say where a zone is after a tier, so this is a choice of this Library.
A margin that is not below `1/K`, or a rate limit of zero, is accepted, but then no
window can end that tier. Crisis requires utilization at least two throughout that
window. Missing measurements cannot establish recovery. `running` is what the window that is not over yet shows so
far: it can begin a tier, but it is no whole window, so it neither ends a tier, nor keeps
one, nor makes a crisis. The result carries the rule-repair obligation but
neither writes its record nor authorizes an emergency. A declared inability to
preserve the repair invariants in crisis prohibits consequential hosting even
outside crisis.

The installed ambient reference can select a closed `recovery` declaration with
margin, stock target, amendment/nonattendance rate limits, crisis capability and
an optional contingency. Its only permitted measures are published triage order,
independent federation verifier mutual aid and admission tightening. The sealed
assessment exposes which declared measures are available in debt growth/crisis;
it executes none and does not waive normal verifier independence.

Selection requires matching authenticated `recovery` state: persisted prior tier,
complete historical aggregate windows aligned with capacity periods, and current
amendment/nonattendance rates. Historical summaries cannot replace the latest computed
measures. The latest utilization and bank use the maximum of pooled and active class
views, which is a choice of this Library as well, and current stock comes from actual anchored
closure accounting. Unknown required class declarations cannot prove recovery.
The two rates are those of the last whole window, which counts as it was when it ended.

A zone or class that has repaired nothing has no capacity. Its utilization has no exact
value, so it cannot prove recovery, but it is no unknown one either: the declared share
of a lineage limits it, and `share * lineages` is what it has at any capacity that is
small enough. That limit begins and keeps a tier, and it makes a crisis if it is held.
Otherwise a zone could avoid every tier by not repairing. The RFC does not say this.

The predicate has to hold for the whole recovery window, and a window can look better
at its end than it was. So the state can also say how high the measures ever were:
`highest` with the `utilization`, `open_stock` and `banked_excess` of the last `whole`
window and of the `running` one, which is there exactly if the state has that window.
Each window of the history can have `highest_utilization`, and `held_utilization`, which
is what the utilization was at least when that window ended. The highest utilization
begins a tier or keeps one. It makes no crisis, because KTP-REPAIR says that one is held:
this Library looks at that when each window ends.
The held one can make a crisis, also while one class is unknown. A state without these
members is still valid, and shows less: the source then answers for what was in between.

`compose_ambient_ledger` makes this state too if the profile declares `recovery`. It
follows every tier from its begin, over all windows since the first breach and over the
earlier profiles. The caller only adds `rule_repair` if that is declared. These are
choices of this Library:

- The two rates are the number of records in one window: those that somebody whom the
  breach affected has amended in it, because harm remained (`LedgerRepair.raised` has the
  second of each amendment), and breaches of the class `seeking-without-attendance`. The
  RFC does not say what they are counted over.
- A tier ends only at the end of a window. What happens after that begins another one or
  none, so a tier that has ended does not come back.
- A window is judged by what was known when it ended. A record that loses its anchor later
  is judged as if it never had one, apart from the rest that its repairer still has to
  take. That can begin a tier or keep it, and never ends one.
- Another profile ends no tier. It has to show a whole recovery window of its own, in which
  no other profile counted, also if it counts in shorter windows. What the last window from
  before shows by the new profile can begin a tier. In a window that belongs to two
  profiles the two rates are unknown, so `measurement_complete` is false until the whole
  recovery window is its own. A profile without `recovery` lets the tier stay as it was.
- A tier stays as long as a whole window has left an excess, and only a later repair
  retires that. So a calm zone keeps the tier until it repairs another breach, also if
  nothing is open any more. KTP-REPAIR 5.4 says that a lull does not clear the excess. The
  form that it gives as an example would let a calm time reduce it.

The semantic frame and modeled geometry retain the selected tier and obligations; capability
hosting denial follows the existing ordered producer and current-use gates.

Recovery selection is optional for component assembly, not a claim that an
ambient-only component is a complete repair deployment. Full deployment policy
must select it.

An optional nested `rule_repair` declaration publishes the recurrence count.
Selection requires a complete authenticated inventory of applicable recurring
rule/profile/consequence-class patterns, including the profile cause associated
with the repair tier. `rule_repair.project_rule_repairs` checks the anchored
record and a ratified anchored amendment separately. An amendment must bind the
same pattern, responsible profile and prior definition, change that definition,
acknowledge the governing authority's breach, name all affected parties, retain
their rights, and carry independent verification distinct from the Oracle.

Each pattern has an independently authenticated exact set of reconciliation
records that drove it. The amendment must cite that nonempty set; a valid but
unrelated reconciliation is insufficient. Citations must retain current anchors
and precede or coincide with the amendment. Self-citation, a no-op amendment,
missing acknowledgment, an unratified amendment or invalid independence leaves
the pattern open. Persisted prior triggering remains binding when recent counts
fall, even before its first record exists. Time and recovery do not close it. The assessment and geometry
retain record completeness and open/closed pattern identifiers; the frame binds
the complete evidence. A new tier entry must name its current responsible profile.

The source owns complete historical applicability/counting, actual governing and
affected parties, independent-party facts at the record date, actual ratification
and changed definition, and the valid reconciliation records and their causal
relationship to each pattern. This is a closed semantic adapter projection,
not a new audit wire format or a mechanism for writing/ratifying amendments.

`assess_forward_amendment` applies the RFC's conditions on constrained changes, as
well as the charter's own approval threshold:

| Classified effect | Condition |
|---|---|
| `reduce-transparency`, `reduce-governor-accountability` | At least 90% of the council approves |
| `change-dispute-process` | `external_review`: `reviewer`, `proposal_digest`, `anchor`, `completed_at`. The reviewer is in `external_reviewers`. |
| `increase-e-base-limits` | `impact_assessment`: `proposal_digest`, `anchor`, `completed_at` |

Each record must name the proposal that was voted on and have an audit anchor of
its own. The RFC does not say when the review must be complete. The Library asks for
both records before the vote. A record completed in the same second as the vote does
not count, because their order is unknown. The caller passes `external_reviewers`,
the reviewers it has established as external. Nobody on the council may be listed.
Without this list no review counts: a person off the council can still be an insider.
An unmet condition gives `AMENDMENT_INVALID`, not
`AMENDMENT_VOID`, and the old rule stands. The trusted provider still classifies
the effect, so a change mislabelled `ordinary-change` is not detected here.
An open rule yields an obligation rather than an invented automatic action
veto. Full deployment policy must select both recovery and rule-repair evidence;
the component options alone do not establish complete repair conformance.

### Crossing-time imported standing

`imported_standing` provides a distinct pure software crossing route rather than
rebuilding local PoR/root/peer contributions and adding an import ceiling.
`derive_federation_factor` uses one factor bounded by the receiver-signed term,
applicable Enforcement Class ceiling and declared lowering result. An invalid
high floor is reported and ignored; an unsigned/unavailable direction provides
no factor, and a factor above one is a void clause. The agreement itself is not
voided and a missing import is not a universal ban on local evaluation.

`calculate_imported_standing` consumes the independently authenticated amount
earned within the sending zone, applies that factor once and then applies all
receiver software ceilings, including repair where selected and the missing-root
restriction. `NativeImportedStanding` retains origin, exportable amount, factor,
raw result and receiver ceilings without inventing local allocation shares.
Native Core/capacity accept the shared bounded-standing union and keep their
existing local Soul and risk calculation. No foreign R or E_trust is an operand.

The draft does not define how to extract exportable standing
from root/peer-containing E_base or combine an import with later locally earned
standing: require actual authenticated exportable evidence, and keep mixed
accumulation unsupported until a separately selected policy defines it.

`InstalledFederationVerifier` now authenticates current import evidence through
an installed source that receives only the actual operation and installed
profiles. Its closed state binds deployment/profile/operation, clock, subject,
sender/receiver and the actual admission identity/time. The source supplies the
actual signed agreement version applicable to that admission, current receiver
acceptance, actual subject/action/substrate and Enforcement Class, and separately
authenticated sender-earned exportable standing.

The initial reference supports bilateral software imports. The agreement
projection requires both parties' terminators/signing authorities, signatures,
effective/expiry times, directional terms, crossing/sovereignty declarations,
dispute/deadline, incident/notice and severance cells. Classified veto delegation,
foreign evaluation, coordinated evaluation inputs and foreign act-binding clauses
are void without voiding unrelated terms. Source clause classification is an
authenticated semantic fact, not natural-language legal interpretation by the SDK.

Only a receiver-signed matching direction supplies a factor. Action/substrate
overrides replace the default when present; if both match, the explicitly named
reference takes their minimum. A selected above-one override cannot hide behind
a valid matching override. Declared lowering results and class ceilings bound
the one factor. This selector policy is explicit rather than an asserted universal
rule for overlapping selectors in the draft.

An admitted attestation must match subject/profile/zones, cross one link, name the
sending zone as the zone in which its exportable standing was earned, have current
validity and registry-verified signatures, and have a witnessed sender signature.
Additional non-witness signatures add no credit. Exportable standing cannot
exceed total attested base standing; foreign risk/effective standing are not
accepted operands. Required sovereignty constraints must be enforced by the
receiver. Personal/reconciliation/veto/delta routes are not silently admitted by
this software standing profile.

Unavailable, expired, severed or unsupported import evidence yields an explicit
unavailable assessment, preserving the possibility of an independently installed
local route. Agreement/attestation expiry bounds the current source horizon;
cached evidence cannot extend it. A new agreement version effective after the
recorded ingress cannot be applied to that old admission. The source owns actual
forward-effective version/admission history and revocations. The sealed result
retains the raw current evidence, semantic frame, factor and void clauses and can
derive an imported standing value under independently supplied receiver ceilings.
Source fixtures model authority facts; actual signature, registry, admission and
export provenance need production adapters. Cross-zone bonds and additional
record/person/multilateral routes remain implementation work.

The installed software import route selects
`standing_binding: admission-digest-ceiling-v1` in its federation profile.
`InstalledStandingVerifier.federation_verifier` requires admissible current
evidence and derives the imported amount directly, retaining receiver identity,
root, generation/IAL/trajectory/adversity and repair ceiling checks. It never
adds local PoR/root/peer contributions to that amount. Unavailable import fails
this explicitly selected import-only route; an independently installed local
route remains a separate selection.

The profile uses the proof schema's existing further-declared-ceiling mechanism:
one `federation_ingress.<digest>` ceiling binds the resulting receiver-bounded
amount to the deployment/federation profiles, admission ID/time, subject/zones,
admission-time agreement body and attestation payload identity. This is a named
provisional Library interoperability profile, not a new RFC-standard wire claim.
The prefix is reserved against provider-supplied additional ceilings. Clock-only
refresh does not change its identity, while another admission or agreement cannot
reuse it. No imported allocation shares are fabricated; wire `peer_share` carries
the actual receiver deployment declaration.

`NativeCoreContext.federation_profile_bytes` requires symmetric current standing
evidence and consistent receiving topology. Claims retain the receiver zone and
cannot outlive federation support. Native geometry requires the matching
`federation_profile_digest` selection and carries the complete bound model and
evidence digests. A real Ed25519 fixture produces base standing 56 and effective
trust 33.6 under unchanged local R 0.4, without local contribution operands.

`InstalledNativeEvaluationVerifier.federation_verifier` refreshes the source after
boundary/repair checks, requires exactly one matching admission ceiling, rejects
proofs predating admission or exceeding the current imported bound, and checks
the exact current geometry model/profile/frame evidence. A still-sufficient
standing amount does not excuse a stale frame after lowering changes. A marked
proof without the selected policy is rejected. The result retains `.federation`
and expires no later than its support. Current invalidity, severance or a changed
admission cannot silently turn an old imported proof into local standing.

The software source must assess the agent through the same admission. A live
standing with no admission, or with another one, gives
`SOFTWARE_ADMISSION_REQUIRED`. `require_resilience_history` still applies: act
records set the foreign agent's adversity ceiling, and an empty record leaves
that ceiling at its lowest value. They add nothing to the imported amount.

### Sponsorship capital before cross-zone bond admission

`sponsorship_capital` supplies exact pure Identity accounting for a complete
home-zone inventory. The input sponsor base is current base standing before
reserve deductions. Each active liability contributes the greater of its
depth-decayed ancestral floor and `stake * (1 - intrinsic_base / 80)`. Expiry
without a violation, maturity and previously established closure retain the floor.
A later standing loss does not reopen a closed bond's active capital charge.

Termination without cause does not release capital. A pending for-cause claim at
expiry remains visible as unresolved and retains the residual; only a sustained
finding discharges it. A transferred residual retains its authenticated current
amount rather than being recalculated at the receiving ancestor's depth. Complete
inventory subtraction includes active, residual and inherited liabilities and
rejects two records of one bond at one depth. Overcommitment remains visible and available staking
capacity is bounded below by zero.

This taper is accounting, never an External Root or E_base composition input.
The projection neither verifies anchors/adjudication/ownership nor reserves funds,
creates genesis or grants root credit. An installed source must establish complete
ownership across zones, actual original stakes/intrinsic standing, prior closure,
transfer history and current adjudication. Penalties are separate: see "What a
violation costs the sponsor" in the usage guide. Cross-zone bond source/root/standing
composition remains next implementation work; bond or agreement end cannot be
implemented as release of permanent residual liability.

`InstalledFederatedSponsorshipVerifier` now binds the complete bond bytes/body,
identity context, deployment/receiver profiles, healthy current clock and separate
opening/current snapshots. It reuses the same directional federation projector
and the existing published root-lineage sponsorship count predicate. The Source
authenticates actual home ownership and complete capital inventories, actual
agreement/admission versions and registry/witness facts, ordinary sponsor
prerequisites, all opening breach zones and their published policies, bond anchors,
withdrawal and severance. This is a semantic adapter contract, not a new wire.

Opening eligibility requires the actual original home base, enough available
home capital before the new stake, receiving/home records, an agreement providing
for sponsorship and an admissible receiver-measured sponsor. The named exact
reference requires the original home base to be exportable; it does not infer or
re-export an imported portion of home standing. Every supplied breach-zone count
must pass its actual published policy, including prior blocking state.

Current credit requires the same origin agreement/admission, current records,
admissibility and sufficient backing, and ends at the earliest bond/origin
agreement/severance end. Its root sponsor basis cannot exceed either the actual
opening receiver measure or the current one. Both use the lesser of actual home
standing and attested exportable standing, preventing an older higher attestation
from increasing the bond's basis. The collateral half is accounting and is never
used as the subject's E_base. A derived end closes the active capital charge while
retaining the ancestral floor. An unrelated current agreement cannot rewrite
opening history or the original termination bound.

The sealed assessment distinguishes `.opening_valid` from `.active`, retains
independently earned intrinsic standing and current home capital, and binds the
derived state as well as source facts in its semantic frame. Crossing an end
changes that frame even if only the clock was refreshed. Ending current credit
does not invalidate a properly established opening, erase earned standing or
release residual liability. Actual root, total-standing and genesis composition
remain next integration work: genesis must match the bond and precede `ends_at`,
and active sponsorship must ceiling total receiver standing at sponsor measure.

Draft reconciliation remains at the maturity boundary: federation FD27 caps
`earnedInB: 80` at sponsor measure 72, while Identity Sections 6.4/8.2 close active
capital at intrinsic E_base 80. The vector does not define whether that earned
field is the same intrinsic quantity. This helper treats its explicitly named
intrinsic input according to Identity closure and does not claim FD27 is resolved.

Cross-zone sponsorship now composes through root credit, total standing and
genesis. `AuthenticatedRootInstrument.issuer_zone` is required for sponsorship:
the installed authority must bind the home responsible for this exact instrument
to its actual signing issuer/registry, never copy a candidate's zone claim.
Unknown home gives no sponsorship credit. A known foreign home requires the
selected `InstalledRootVerifier.federated_sponsorship_verifier`, matching policy,
home/receiver and complete authenticated body. The root retains raw signed inputs
while using the receiver-measured basis for its exact score and the earlier
effective end. The liability taper never becomes a root composition input.

Current root verification supplies the receiving zone from its independently
installed expected zone when absent and rejects a conflicting explicit context.
Inventory and candidate sources receive those normalized context bytes, so their
scope/digest/caching must use that exact context. Foreign candidates without the
applicable policy are ineligible before strongest-single selection; a stronger
unaccepted foreign bond cannot displace a valid local alternative.

The selected root profile declares `root_binding: credit-digest-ceiling-v1`.
Native standing adds the reserved `federated_sponsor` total-standing ceiling and
one `federated_sponsor_credit.<digest>` ceiling carrying the same bound. The digest
uses canonical exact root basis, deployment/profile, complete bond identity,
parties/zones and effective end. It binds current credit without inventing a
local contribution or double-applying a factor. These are further-declared
ceilings under a named provisional Library profile, not RFC-standard new wire
fields. Providers cannot replace either convention. Proof binding rejects stale,
duplicate or unselected markers, even if an unrelated tighter cap would conceal
a changed root contribution. Unrelated capital changes need not alter an unchanged
credit identity, but current eligibility and support still require revalidation.

Whole standing is bounded at the receiver's sponsor measure in addition to every
ordinary ceiling. An integration fixture makes sponsor measure 18 bind below the
generation ceiling of 25. A fresh Ed25519 proof passes all eight verification
stages with selected foreign support and fails current verification after that
support is withdrawn within the proof lifetime. Expiry remains bounded by the
supporting assessment and effective bond end.

`InstalledTrajectoryVerifier.federated_sponsorship_verifier` has a symmetric
`federated_sponsorship_profile_digest` selection and retains
`.genesis_federated_sponsorship`. Genesis or a first successor's genesis predecessor
must match the actual bond, historical opening, receiving zone and birth time
inside both the signed interval and `ends_at`. Current activity is not required
to establish an otherwise valid historical birth. Signed trajectory tests accept
an expired-today bond valid at birth, reject birth at its effective end and retain
the same restriction through the predecessor path. This creates no genesis record
and does not supply durable capital reservation or operational penalty enforcement.

### Federation record delivery

`InstalledFederationRecordVerifier` selects the private
`reached-subject-exposure-and-anchor-notification-v1` profile. Its installed Source
authenticates the exact record digest, subject, origin, current registry/witness
facts, signed bilateral agreements, complete reached-subject inventory and prior
breach deliveries. Coverage includes standing admitted under the agreement, a
bond held or previously opened there, or an admitted attestation. Breach and
for-cause withdrawal produce mandatory exposure destinations, never foreign
closure. An unenforced sovereignty constraint retains a blocked obligation.

Anchoring notifications instead use actual prior breach delivery, bound to the
subject, breach anchor, origin, signed agreement digest and delivery time. This
reference selects the exact same signed agreement terms; amended-term migration
is unsupported. Delayed delivery after local reconciliation still requires the
notification. Its generated `plan.notification_payload` contains exactly the
breach and reconciliation anchors. It is not a reconciliation record and never
closes receiver exposure, including for persons. Veto, delta and personal
reconciliation records have no route. Positive attestations remain a separate
selected import path; agent reconciliation-body delivery is not implemented.

The assessment retains raw record/Source evidence internally for verification;
these fields are not delivery payloads. Exposure routing does not invent or strip
an RFC exposure wire record: Service must deliver the authenticated exposure
record under the selected protocol, preserve constraints and perform local review.
No messages are sent, standing changed or delivery completion asserted. Complete
deployment composition and production authenticated delivery adapters remain.

### Execution observation

`InstalledExecutionObservationVerifier` selects the private
`decision-bound-boundary-observation-v1` profile and the zone's declared
enforcement level. Source authenticates the complete historical decision and
actual boundary observation records, their semantics and authority, actual route
enforcement and authoritative absence. A failed lookup must raise unavailability,
never manufacture `decision=None` or `observation=None` as authenticated absence.
Library checks exact original record digests, whole operation (including parameters,
request identity and replay domain), actor, zone, topology epoch, decision identity
and time. Wrong-scope/binding observations are retained as evidence but supply no
execution claim; missing observations remain `unverified`.

Bound dispatch after any denial, including an independent gate denial with stable
environmental supervision, returns a bypass with conformance-failure and breach
record obligations. Authenticated absent decision plus observed dispatch on a
route with no enforcement point is also a bypass, even if the observation
references a nonexistent decision. Bound `non_dispatch` means `not-executed`
even after a permit. Here `executed` is the EO contract's dispatch vocabulary;
it does not confirm the downstream effect in optional proposal #139.

All three retained EO source cases are exercised along with scope, substitution,
clock, historical-byte and independent-gate cases. The installed tests model
Source authority, not an actual production execution boundary. No failure or
breach is persisted by the library; Service must record/open and enforce it.
This post-decision classifier supplies no authorization and does not renew or
extend the original proof. Full deployment selection and production boundary
adapters remain separate release requirements.

### Importance and supplied normative demand

`InstalledNormativeDemandVerifier` selects a private
`maximum-whole-action-demand-v1` declaration naming each importance/supplied-input
authority and one pinned external Draft 2020-12 schema. Source authenticates a
complete current inventory of actual signed judgments, whole-action demand
calibration and actor/operation/grant/evidence/zone/topology scope. Library checks
declarations, schema, complete inventory, exact scope and validity, then takes
`max(pre_normative_demand, each supplied whole-action demand)`. Lower proposed
demands cannot lower the baseline. It neither sums judgments nor changes risk,
standing, effective trust, grants or executable ceilings. Missing required input
prevents classification instead of synthesizing a favorable default.

`InstalledDemandClassifier.normative_demand_verifier` requires a symmetric
`normative_input_profile_digest` in the classifier declaration, and an explicitly
healthy clock. `NativeCoreContext.normative_demand_profile_bytes` binds the policy
through Core; `.pre_normative_demand` and `.normative` retain the original demand
and assessment. Claims cannot outlive the supporting judgments. Geometry selects
`normative_demand_profile_digest` and records the modeled `normative_demand` term
with raw Source evidence, external schema, policy and semantic frame. Exact
enclosure/boundary topology must agree where selected. Prior/Soul vetoes and the
existing supervision own-increment/release rules continue to restrict independently.

The native current-use facade selects both `.normative_demand_verifier` and
`.normative_classifier_profile_bytes`. It refreshes actual Source evidence,
requires the exact current classifier/profile/frame/model and topology, rejects
increased demand and caps expiry. A carried normative term without an installed
policy is rejected. The trusted invocation adapter must still independently
reconstruct current demand under the declared classifier; requester-supplied A
is never that reconstruction. Complete deployment/API policy selection remains
pending, so this component selection is not a deployment conformance claim.

Schema resolution is closed to the pinned installed schema and its local
references. HTTP/file/uninstalled references cannot retrieve content and fail
with validation error. Content adequacy, judgment legitimacy, actual signatures
and calibration remain external responsibilities. Real signed producer/current-use
fixtures exercise the binding with modeled Source facts; the entire 23-case L11
suite and production normative-adapter interoperability are not claimed here.

### Registered hand-back records

`InstalledHandBackVerifier` selects the private
`registered-template-and-sealed-context-v1` adapter profile and validates the
exact proposed `hand-back.json` schema (SHA-256
`16b35ea7f651d08551b35c5cd978d2b52889438640974fa27d963ce5510a8be4`).
Raw messages never directly construct a domain record. The Source authenticates
the actual stop, subject/class, issue/reissue instants, registered template,
accountable endpoint, independent recourse, subject repair route and full sealed
context manifest. Where a lease exists, its subject/class, time and full original
template digest must agree; registering a newer template cannot replace the
grant's template. Class acknowledgment ceilings and minimum reissue floors apply.
RFC3339 fractional seconds are compared exactly, including beyond microseconds.

The primary endpoint is the software subject's own delegator or the person
subject itself, including on sovereign refusal. System/principal stops require
an independent contest route, excluding agent, measurers, operator and affiliates.
Sovereign Soul refusal requires the actual authority/protocol closure; an
undetermined route names its consulted registry without inventing an authority.
Clearance applies the same rule to the evaluation that issued the stop, as
"Conditional Clear construction" below describes.
Actual custody, registration, independence and authority resolution remain Source
facts, not inferred from a syntactically valid address or reference.

Library checks the actual ciphertext hash, registered endpoint key and redaction
policy, full context sections and authenticated agent-unreadability fact. It
never receives the plaintext or decryption key. Source must verify the actual
encrypted content and key/custody truth. Test fixtures use AES-GCM ciphertext
with modeled registry/custody/manifest facts; this does not establish a production
sealing profile or custody boundary. Counterparty-copy redaction remains pending.

Delivery evidence includes the actual attempt's capacity/reachability and receipt.
Unknown/exhausted capacity, an unreachable channel or absent accepted receipt
means `parked`. A forged `delivered` assertion is a protocol error. Neither
parking nor delivery authorizes action. Invalid records return sealed failure
with protocol-error recording and defect-routing obligations to the installed
channel defect endpoint; they are never silently converted into another state.
Operational Source exceptions propagate rather than inventing a recipient or
clearance. Service owns durable escrow, retry/escalation, actual receipt/ack and
failure recording; this verifier performs none of those effects.

An installed hand-back, bootstrap, hysteresis, delivery, mint-stop or
decision-review policy claims the capability, so the deployment profile must
have a complete `hand_back` section that meets the pinned deployment schema.
Construction fails without it, including when the missing or malformed part is
one the policy does not use. Other sections may stay sparse. Each policy may be
stricter than the declared class terms, window, ledger owner, default endpoint
and review schedule, never looser. The recipient and its capacity binding must be
the declared ones. Declared ledger retention is not compared, because the
specification does not say whether it is a floor or a limit.

This is primary-recipient record validation, not the complete hand-back capability.
Clearance/lease validation, routine expiry versus adverse environment failure,
adjudicated hysteresis, relational reissue/replay, unmanaged/demotion transitions,
native result composition and broader source-vector coverage remain pending.
The current reissue instant binds the actual Source-owned lease record and class
minimum; it does not yet derive escalation from the complete hysteresis ledger.

### Lease and non-Clear projections

`project_lease` performs exact deterministic checks over authenticated semantic
grant/intent facts. It binds subject, whole operation, consequence class, actual
principal, declared authority, principal-token digest, original template and
current grant epoch. A relation-state mutation cannot use a Logistics or
Coordination intent. Duration ceilings are 72 hours for Logistics and 30 minutes
for Coordination; Relational is a single-use nonce with no duration field value.
Consumed, revoked and superseded-epoch grants are inactive. No nonce is consumed
and no grant is minted/renewed by the library. The principal token must have
been valid and within the declared freshness bound at mint time; its later expiry
does not retroactively end the independently bounded lease. A fresh environment
proof never moves the lease's end. These facts require an authenticated Source;
calling pure arithmetic on requester dictionaries establishes no authority.

`InstalledNonClearanceVerifier` selects private
`authoritative-non-clearance-v1` projections for `Expired`, `Revoked` and
`Exceeded`. Its Source authenticates the actual managed relation, current signed
grant/intent/epoch and active stop record. Routine `Expired` requires an actually
expired duration lease and no active adverse stop; its projection contains only
the registered reissue path. Clearance also reports an authentic proof that has only
passed its signed expiry as `Expired`. It follows the installed proof-refresh
path when one is selected, otherwise this same reissue path. It carries no hand-back, contest, human interrupt
or hysteresis contribution. Revocation/epoch/consumption cannot masquerade as
routine expiry. Adverse projections bind the actual stop's variant, reason,
issue time and full hand-back digest, plus the same original lease/template.

The nested hand-back must validate and remain resolved or parked. Neither state
permits action. Raw adverse records are not hysteresis-countable here:
`.adjudication_required_for_counting` marks the evidence needed before counting,
not a requirement to initiate a new hearing. Actual ledger adjudication/escalation
is a later installed contract. Operational/contract errors from either Source
propagate with their provenance; malformed private projections instead return
protocol-error/defect-route obligations. No invalid message is coerced into a
different clearance variant.

`Clear` construction is explicitly unsupported in this component. It is not an
RFC clearance-wire implementation or a complete hand-back capability. Next work
must validate the registered template before a fresh native result can construct
conditional `Clear`, enforce relational reconciliation/reissue and commit-time
single-use fencing, and compose adverse native outcomes with this sum. Actual
principal/lease signatures, key custody, authoritative absence, durable atomic
consumption and delivery remain Service/deployment responsibilities. All results
in this component have `.action_permitted=False`.

### Conditional Clear construction and pre-registered recourse

`InstalledHandBackTemplateVerifier` validates actual original registration under
the explicit private `registered-template-and-sealed-context-v2` profile.
It shares recipient/SLA, recourse independence, subject repair and redaction
invariants with record validation. V2 registers system/principal contest branches,
the applicable sovereign authority/protocol closures and an undetermined registry
branch before grant. Source authenticates the complete applicable-authority set
and registration status. Stop-time selection uses the actual authority and never
rewrites the full template digest the grant signed. The older private fixed-arm
record profile remains record-only; it cannot supply a template for Clear.
This is an internal adapter representation, not an added RFC template wire.

`InstalledClearanceVerifier` selects
`native-template-lease-clearance-v1` and one exact installed native verifier,
template verifier and authoritative non-Clear policy. `NativeEvaluationResult`
retains its producing verifier identity. Clear cannot use a result from another
installed policy, another operation/deployment, another time or different current
geometry. Current Source facts independently authenticate the managed relation,
signed grant/intent, grant epoch and active stop registry; authenticated absence
must never be synthesized from a failed lookup.

Conditional Clear requires a currently active duration lease and the exact
original currently registered template, registered before the grant. It copies
native supervision and tightened constraints byte-for-byte and expires no later
than the native result, lease, template evidence or current registry evidence.
A 72-hour lease never extends the ordinary ten-second proof limit. A required
adjudication failure remains a failed native prerequisite even when supervision
would otherwise be stable. Known adverse state resolves through the independently
verified non-Clear path when its actual hand-back is available; otherwise an
explicit `.hand_back_required` obligation remains and no valid clearance variant
is constructed. Routine lease expiry uses only the validated Expired/reissue path.

A registered stop must say which evaluation issued it. The clearance state carries
this as `stop_evaluation` beside `adverse_stop`, and only then:

| Member | Value |
|---|---|
| `proof_digest` | Digest of the complete Trust Proof of that evaluation |
| `evaluated_at` | Its time in seconds, not after the stop's `issued_at` |
| `soul_stop` | `"veto"`, `"undetermined"`, or null when Soul did not end it |
| `soul_authorities` | Each authority that vetoed. Empty unless `soul_stop` is `"veto"`. |

`originating_evaluation` in `v3.clearance` builds this value. Every stop resolver
also puts it in `cause_bytes`, so a preparation Source only copies it to the registry.
A resolver refuses the stop if the registry then holds anything else.
Use null when no evaluation issued the stop. Only a `Revoked` stop can say so, because
an `Exceeded` stop is by definition the result of an evaluation.
The result is `CLEARANCE_STOP_EVALUATION` if the member is missing or malformed, if
an `Exceeded` stop holds null, or if the member names this evaluation but disagrees
with it. The same applies if it names an earlier evaluation of the same proof and
denies the veto or the missing answer that the proof itself carries. If it names
another proof, the Library cannot compare it: the registry must be right.

After a veto, only an authority that vetoed may close the stop. After an unanswered
Soul question, the stop must carry the undetermined route. Where Soul did not end the
evaluation, no sovereign may close it. Anything else is `CLEARANCE_SOVEREIGN_STOP`,
also in later evaluations. An unrelated stop keeps its own recourse, even one issued
in the same second.

The clearance profile may hold `soul_authority_bindings`, a map from the URI a veto
names to the sovereign registered in the template. An authority that is not in the map
matches only its own name. `InstalledNativeSoulStopResolver` needs the map and must
hold the same one. The native result must be about the actual operation, else the
result is `CLEARANCE_NATIVE_BINDING`. These members are a Library format.

`ClearanceAssessment.conditional_clear` is a prerequisite projection, not an
execution permit; `.action_permitted` remains false for every variant. Service
must authorize and fence actual current state at commit. This component creates
no grant, human endpoint, sealed bundle, durable escrow, lease renewal or effect.
Native failures without an already resolved stop still require runtime resolution
against the registered template, not a bare final adverse clearance.

Relational Clear is explicitly unsupported by this selected profile, and an
enabled claim is rejected. Its anchored reconciliation/reissue, accountable human
decision and atomic nonce consumption must be composed before enabling it.
Complete deployment/capability selection, adjudicated hysteresis, unmanaged/
demotion behavior, broader source cases and production Source/custody/delivery
adapters remain open. Real signed native/readiness fixtures validate the selected
duration path with modeled registration/grant/stop facts; they do not establish
those external production boundaries.

### Adjudicated hand-back hysteresis

`InstalledHandBackHysteresisVerifier` selects the private
`capped-linear-adjudicated-hysteresis-v1` policy. All numbers are declarations:
per-class minimum/increment/cap, pricing window, ledger owner/append protocol,
retention and repeated-overturn threshold. This reference uses prior confirmed
adversity on the same subject across classes; the priced stop's class supplies
the finite delay cap. Its retained-history contract covers the window plus the
largest class cap, sufficient to recompute still-binding prices. This is a
reference-policy requirement, not a universal RFC retention formula.

Source authenticates the complete zone inventory, actual current audit head and
sequence, governing policy and actual priced stop. Adjudication timelines bind
the exact stop anchor; false findings bind the attestation that caused Exceeded;
expungements bind the actual stop and overturn/finding record. Same-tick ordering
uses audit sequence, never identifier/hash sorting. Expired and pending entries
never increase delay. Upheld contests and causally false attestations are excluded
immediately, even while a missing append-only expungement is reported as a
correction obligation. Unrelated findings/expungements cannot remove history.

The assessment retains both original issued pricing (knowledge then available)
and corrected pricing. Later confirmation cannot retrospectively raise the old
bound; later findings can remove wrongful prior history. The original hand-back
remains valid as historical evidence. `.priced_stop_expunged` identifies when the
priced stop itself is no longer an active basis; a price is not a grant gate or
permission to keep enforcing an expunged stop. Future grant checks must consider
all applicable surviving bounds. Separate zone-wide per-revoker overturn counts
and accountability obligations never become subject delay or an invented standing
deduction. Service applies its declared accountable process and actual corrections.

`InstalledHandBackVerifier.hysteresis_verifier` requires a symmetric
`hysteresis_profile_digest` and matching deployment/zone/class minima. The actual
hand-back Source additionally supplies `stop_anchor`. Validation binds actual
variant, subject/class/time/anchor and exact original issued reissue bound to the
ledger assessment, with the shortest evidence expiry. It retains `.hysteresis`
for audit and correction work. Source failures propagate without accusation of
hostile wire; hand-back body/bound mismatches remain protocol errors.

Grant-time reissue enforcement is a separate selected component described below;
pricing alone does not establish grant eligibility. Clear requires that component
whenever hysteresis is selected. Relational reconciliation remains unsupported.
Source completeness, signatures, actual append/expungement,
revoker sanctions and durable fencing remain external. These Source facts are
modeled in tests; no ledger write, personal score or production append protocol
is claimed.

### Grant-time reissue enforcement

`InstalledHandBackReissueVerifier` selects private
`historical-capped-bound-and-grant-epoch-v1`. Its installed Source authenticates
the actual complete signed grant digest, actor/whole operation/class/issuance,
real grant audit position, current protected grant epoch, complete current audit
history and the governing profiles of surviving applicable stops. The ledger
owner/append protocol and current profile are pinned; historical bodies are
checked by digest and zone. Today's curve never replaces the historical curve
that priced an earlier stop. Expunged or unrelated stops need no obsolete pricing
body merely to delay nobody, while their actual findings remain validated.

Each surviving same-subject/class stop must precede the grant in audit order,
and the grant's issuance must meet its corrected reissue bound. Waiting until
after a bound cannot repair an early issuance. Corrected facts can remove wrongful
history, as the RFC requires; they do not mint a grant, erase current revocation,
roll back the protected epoch or dispense with a fresh native evaluation. The
epoch preserves invalidation when older audit history passes its retention bound;
Source must authenticate its durable monotonic continuity, including restart.
That property is not established by a counter value supplied by a requester.

The complete historical window is required for active price computation. If the
governing cap had fully elapsed before grant issuance, that cap proves the old
bound satisfied without guessing missing older counts. Diagnostics retain exact
bounds, cap proofs, ignored expungements and append/correction/accountability
obligations. A hypothetical shared quote validates the complete inventory and
supplies diagnostics; it creates no adverse event or extra delay. Revoker window
expiry is bounded even when no raw Source record changes.

`InstalledClearanceVerifier.reissue_verifier` requires symmetric
`reissue_profile_digest` selection and the identical installed hand-back
hysteresis verifier. Clear binds lease/issuance/current epoch across its registry
and the gate, requires eligibility and caps validity by gate evidence too. Missing
policy or mismatched Source epochs cannot be silently ignored. Existing native
policy, template, proof, supervision and constraint checks remain prerequisites.
No code here signs, mints, renews, consumes or dispatches anything; Service must
fence the actual ledger head/profile/epoch and remaining authorization at commit.

Relational reissue and Clear remain explicitly unsupported in this selected
profile pending anchored reconciliation, accountable human decision and atomic
single-use composition. Complete deployment activation, actual signature/registry
adapters and all broader hand-back families remain separate requirements. Tests
combine real signed native/readiness results with modeled grant and ledger facts;
no production epoch durability or append-protocol claim is made.


## Revised optional software profile #131 (2026-11-04)

The selected native-duration software adapter now follows proposal commit
`652c06b68af7f6ee0785ab14399be68bc458843e`. Its private installed Source policy,
requester/executor binding, class-dependent repair, level-dependent supervision,
unknown novelty domains and capacity-veto code are described in
[native-v3-usage.md](native-v3-usage.md). Exact source snapshots and bounded
component coverage are recorded in
[traceability/v3-release-set.md](traceability/v3-release-set.md).
The artifact/profile identifiers are versioned with no earlier-wire fallback.
The implementation remains provisional.


## November 7 source reconciliation

The current #165/#201 person rules and PS13 now drive installed concurrent Root
selection; see the usage guide for the authenticated per-instrument institution
facts and validity boundaries. Corrected geometry boundary cases are exercised
unchanged from upstream without local request-digest repairs. The current FD27
uses an active second-generation bond with earned standing 44 and sponsor
receiver measure 40, resolving the earlier fixture's threshold ambiguity. Its
selected live-bond/measure component is tested; the separate closed-bond/L21
question remains deferred. Governance AM17/AM18 confirm that both increasing and
easing recurrence count are void under the existing protected effect rule.
Latest #131/#139 heads are rebases with identical contract/schema/vector bytes.
No root version, normative pin, final tag or RFC hold is changed.
