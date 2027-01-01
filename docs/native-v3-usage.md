# Candidate native 3.0 API and adoption

Import the native API from `kinetic_trust_library` or
`kinetic_trust_library.v3.api`. Both expose the same entry points and immutable
RFC v3.0.0 pin. One import place holds every installed checker and issuer, the
`Authenticated...` types that your Sources return to them, the failures those
Sources may raise, and the digests that bind them together.
`digest_canonical_value` calculates a `profile_digest` or `deployment_digest`, and
`canonical_json` writes the bytes that a Source returns or signs.
Requests, operations and complete proofs have their own digest functions.
Modules below `kinetic_trust_library.v3` can still change, so import from
them only what this guide names. Install the `v3-proofs` extra for canonical
JSON, schema and cryptographic operations. The 2.1 modules are gone; see
[moving from 2.1](#clean-break-migration-and-final-tag).

In this guide, "the Service", "the host", "the caller" and "the consuming
product" all mean the application that adopts the Library. They do not mean the
`kinetic-trust-service` package, which only joins an application to its
installed policy. That package's
[list of duties](https://github.com/tamed-autonomy/kinetic-trust-service/blob/main/docs/duties.md)
gathers them in one place.

The [sample program](../examples/evaluate_one_action.py) installs a complete
evaluator from these names alone and evaluates four actions. Its sources are
modeled in memory: replace each of them with one of yours.

## Provisional Celestial calculations

`kinetic_trust_library.v3.celestial_profile` offers pure validity projection,
latest causally observable event time, linear and exponential trust degradation,
and step tier ceilings. Its exponential curve uses `ln(2) / half_life` from
RFC PR #222. Callers supply the latency class; the RFC's distance ranges leave
gaps and boundary questions, so the Library does not classify a distance
automatically. Class 5 requires a declared mission-duration cap. The validity
formula uses the RFC's numeric departure-tier input and does not invent factors
for behavioral variance or mission criticality.

These calculations do not issue or verify Extended Trust Proofs, attest a
departure, establish current remote state, or authorize transit actions.
Ordinary v3 Trust Proofs retain their ten-second lifetime. RFC PR #209 names
the unresolved relationship between that lifetime and Celestial validity caps.

## Installed graph

All constructors receive independently installed policy and trusted provider
interfaces. Actual workloads do not select profiles, source expectations, key
roles, registries, authority mappings or freshness limits. A Source authenticates
its original facts/artifacts and actual scope; giving a requester-created record
an `Authenticated…` type does not authenticate it.

| Entry point | Result and responsibility |
| --- | --- |
| `InstalledProofVerifier` / `InstalledProofIssuer` | Complete pinned native proof verification or checked issuance through a separate signer. `TP_CLEAR` permits attempting remaining checks. |
| `InstalledLiveRootVerifier` / `InstalledRootVerifier` | Current complete inventory/lifecycle and exact instrument binding. `RootProofBinding` binds one evaluation snapshot and does not supply a long-lived current registry resolver. |
| `NativeCoreClaimsSource` | Derives software proof claims from bound installed Core/standing evidence. |
| `NativePersonClaimsSource` | Derives person standing claims from signed acts, institutional Root, Soul and exact five-factor evidence. Eligibility and operational human capacity remain separate. |
| `InstalledNativeEvaluationVerifier` | Actual invocation/proof association, geometry, readiness and selected current native gates. Keeps every constraint, veto and supporting deadline. |
| `InstalledClearanceVerifier` | Actual current managed relation, grant/intent, registered template and selected authority/formation/reissue gates. Returns typed conditional Clear or non-clearance. |
| `InstalledSoftwareConsumptionVerifier` | Optional selected duration software profile: independently signed current decision, complete original prerequisites, actual destination/workload/session/evidence and non-widening native/software restrictions. |
| `InstalledSoftwareReadinessVerifier` | The same check of a signed software decision for a zone that declares no hand-back. The signed readiness decision is its required prerequisite; there is no lease, intent, management or authority audit. |
| `InstalledSoftwareCheckpointVerifier` | Pins the consumer/reservation graph; rechecks an existing continuing invocation through current native/software gates without reserving/reaccepting ordinary replay. |
| `InstalledSoftwareDecisionIssuer` | Validates unsigned installed-source inputs before signing and rechecks the completed artifact with retained continuity. |

`InstalledManagementVerifier`, `InstalledAuthoritySeparationVerifier`, registered
hand-back/template/non-clearance verifiers and actual provider interfaces are
installed before these composed paths. The software consumer requires current
management and structural authority checks. It binds the current repair and
ambient state that every evaluation needs. Its initial adapter still explicitly
rejects relational/reissue, federation and normative-demand prerequisite
combinations until their complete original-artifact bindings are selected and
implemented.
Protected native carriage includes its complete signed geometry carrier in the
required software prerequisite order; a local-only order cannot downgrade it.
Selected adjudication gates pin exact ordered policy identities and bind every
required signed token. Optional gates remain optional under their installed
policy. Checkpoints reverify retained tokens; replacements require a matching
new software decision and preserve original token deadlines.

Every returned `action_permitted` is false. Conditional Clear/consumption names
the conditions the Service must satisfy, including native constraints and all
software ceilings/supervision floors. The Service owns actual identity/transport,
current registry and key authenticity, measurements, complete durable state,
atomic fencing, scheduling/interruption and effects. No Library result alone
dispatches or confirms a target effect.

## Typed return paths

| Actual current failure | Installed resolver |
| --- | --- |
| Required adjudication gate | `InstalledNativeAdjudicationStopResolver` |
| Failed current readiness | `InstalledNativeReadinessStopResolver`, including fresh existing-invocation revalidation |
| Authenticated Soul veto | `InstalledNativeSoulStopResolver`; preserves the named sovereign's closed protocol |
| Native capacity excess/equality/uncertainty | `InstalledNativeCapacityStopResolver`; preserves measured-versus-unknown reason distinctions |
| Actual software availability/capacity/ceiling loss | `InstalledSoftwareStopResolver`; rechecks the pinned current-use graph |

Select a resolver from the actual verified failure family. A bad candidate is
not an authenticated Soul/capacity finding. Existing registered Revoked/Exceeded
records use typed current non-clearance; repeated preparation does not create a
new event. Preparation Sources genuinely seal/register the cause and hand-back;
the Library rereads current state and checks the exact record, original grant,
admission and registered recourse. Acknowledgment alone is insufficient.

Ordinary request IDs remain unique for their replay-domain lifetime. Repeating
ordinary acceptance yields `RB_REPLAY`. Continuing-use revalidation has the
separate `RB_CURRENT` prerequisite and never calls reserve. Original proof,
readiness, grant, observation and key deadlines remain binding; a fresh query
does not renew them. The next recheck can be earlier than signed-artifact expiry.

## Clean-break migration and final tag

| 2.1 usage, now removed | Native replacement |
| --- | --- |
| Root `DeploymentProfile` / `EvaluationRequest` objects | Explicit native canonical declarations, actual reconstructed complete operation and installed typed evidence graph. No conversion/default shim. |
| Legacy risk context/weights | The five declared native Risk Factors; missing measurement stays unknown/restrictive. Criticality belongs to demand. |
| Legacy proof claim/model/parser | Pinned closed native proof schema, explicit subject kind, current Root binding and exact complete proof/request association. |
| A single positive component result | Composed current prerequisites, actual grant/template, applicable conditional software checks and Service commit conditions. |
| Software-only standing/proof assumptions | Separate signed-act standing, person proof, eligibility and independently reviewed human measurements. |
| `core.evaluate`, `models`, `proofs`, `protocols`, `soul_constraint`, `trajectory` | No module of these names. The [contract table](traceability/library-contracts.md) lists what covers each part of the RFC now. |
| The PyCA signer and verifier with the `cryptography` extra | Your own signing adapter, and verification inside `InstalledProofVerifier` with the `v3-proofs` extra. The `cryptography` extra is gone. |

The prerelease package root and RFC pin already target v3.0.0. Final release
qualification still requires applicable tagged cases, installed-package checks,
and verification of Service composition with product-owned sources and fences.

Final person trajectory and imported/local composition,
person-proof prose reconciliation and stronger named crypto/receipt profiles
remain exact source decisions. Optional emergency/Oracle-mesh/downstream-effect
profiles are explicitly unsupported by the ordinary native path. Local fixtures
and passing tests do not turn those limits into implemented deployment behavior.

Complete native evaluation installs only a declaration accepted by
`validate_deployment_declaration` from `v3.api`. This uses the bundled closed
schema and exact provisional catalog, checks the five weights without tolerance
or rescaling, required boundary/readiness binding, numeric controls, catalog
membership, aliases, normalization and known category dependencies. It performs
no network schema/catalog retrieval and does not approve a policy installation.

### Sensors

`InstalledEnvironmentVerifier` turns raw readings into the five Risk Factors. Install
it with the deployment declaration, your source, the digest algorithm and one
KTP-SENSORS 2.2 configuration for each Risk Factor:

```python
InstalledEnvironmentVerifier(deployment_bytes, source, "sha256", (density, trend, pressure, resistance, coverage))
```

Each configuration is canonical JSON. Together they must agree with the deployment,
or the installation is refused:

- The configured feeds of a factor are exactly the declared `feeds` that populate one
  of its signals, with the same `independence_group` and `independence_evidence`.
- `aggregation`, and each slot's `id` and `weight`, repeat the factor's own
  `aggregation` and `signals`. For `max` and `min` a slot's weight is 1.
- A signal with several feeds needs an `aggregation_slots` entry. The order of its
  `alternatives` is the order in which they are tried.
- No feed fills two slots of one factor.
- A feed in two configurations differs only in its `normalization` and `weight`. A
  feed's own `weight` is never used, because the slot's weight counts.

**Freshness.** `stale_threshold_ms` is how old a reading may be. Without it the limit
is five times `refresh_interval_ms`. A longer limit needs a text in
`stale_threshold_reason`. The RFC asks for a recorded reason but gives the member no
name, so this name is this package's choice. A feed with `refresh_interval_ms` 0 is
asked for every evaluation, and its limit is 0. Its answer must be new and at most 10
seconds old. The RFC gives no number, so this package takes the longest life of a Trust
Proof. A feed without a refresh interval is refused.

**Scale.** `normalization` gives the raw values that mean 0 and 1. The Library
calculates the position between them exactly, applies `clamp` (default true) and then
`invert` (default false), and rounds only a value without a finite decimal, upward.
With `clamp` false, a value outside the scale counts as no reading. Three rules join
this to the deployment:

- A signal that the catalogue already ranges from 0 to 1 as a ratio needs no scale.
- A declared `min-max` method needs `source_range` in its `parameters`, and `invert` or
  `clamp` where they differ from the defaults. The scale must equal all three. Of the
  RFC's other examples only `edge_value_normalization`, a note, may stand beside them:
  the Library refuses a parameter that it would not apply.
- A category, a text, a moment, or a method other than `min-max` cannot be calculated
  here. Its feeds take no scale, the source reports a `normalized` value, and the
  assessment lists the signal in `attested_normalizations`.

**What the source returns.** `verify` receives the evidence, the installed deployment,
the sensor configurations, the operation and the time. It returns
`AuthenticatedEnvironmentEvidence` with this body and the label dependencies:

```json
{"factors": {"evidence_density": {"signals": {"world.chemical.co2": {
  "coverage_complete": true,
  "denominator": 1,
  "equivalent_backups": ["co2-b"],
  "readings": {"co2-a": {
    "observation_id": "co2-a/8812",
    "observed_at_ms": 1764072000123,
    "raw": 1800,
    "authenticated": true,
    "new_response": true,
    "independence_confirmed": true}}}}}}}
```

| Member | What the source states |
| --- | --- |
| `coverage_complete` | The readings cover the signal's whole declared population. |
| `denominator` | How many events or items a rate was taken over, and 1 for a plain measurement. With 0 the signal is unknown. |
| `equivalent_backups` | Feeds after the first that measure the same signal, scope, population and interval. |
| `observation_id` | One name for one observation, whichever feed delivers it. |
| `observed_at_ms` | When it was measured. Sending or signing it again does not change this. For an aggregated window, use the window's start. |
| `raw` | A number, or a KTP-TRANSPORT 9.3 aggregation entry, whose `value` counts only with a `sample_count` above 0. For another statistic, call `read_aggregation_statistic` and report the number. |
| `authenticated`, `new_response` | The reading is genuine. The feed answered this evaluation, not an earlier one. |
| `independence_confirmed` | The declared failure domain of this feed is established. |

Leave out a feed that did not answer. `evaluate` takes the time twice, as
`evaluated_at` in seconds and `evaluated_at_ms` in milliseconds, plus
`clock_healthy`. Both must name the same second.

**What the Library then decides.** A feed is current if it is enabled, genuine, not
from the future and not older than its limit. A reading exactly at the limit is
current. A feed that failed for one signal failed for every signal it populates, in
every factor, and each of those factors lists it in `undefined_inputs` as `absent`,
`unanswered`, `undefined` or `stale`. The first current feed of a slot counts. A backup
counts only if it is equivalent, its failure domain is confirmed, and that domain
differs from the domain of every failed feed before it. If nobody knows what a failed
feed depended on, nothing can replace it. One observation that appears twice is
refused, also under another feed's name. A signal without a usable reading, a complete
population or any declared feed is unknown, never zero, and makes its factor
unobservable with a decision stress of 1.

The assessment also returns `feeds_active`: for each factor, how many feeds were
current and how many are configured. KTP-AUDIT 3.2 records both.

Name the same configurations in `NativeCoreContext(sensor_config_bytes=...)`, and in
`NativePersonClaimsSource` for a person. Core refuses an environment that was read
under others, and the signed geometry lists their digests as evidence.

Finding outliers, calibrating a sensor and comparing feeds that disagree
(KTP-SENSORS 6.3 and 7) stay with the source. It reports `authenticated: false` for a
reading that it does not accept.

**Label dependencies.** `label_set_dependencies` is a tuple of aggregated signal IDs:
every category, denominator predicate and bin that the measurements depend on. Each
listed signal needs installed labels, and the known enum, boolean, entropy and reviewed
predicate dependencies cannot be left out. The source adds all others, including those
of derived numeric classifiers. The Library does not infer them from signal names.
`catalog/label-requirements.json` is the Library's own list. It is separate from the
unmodified source catalogue and records its scope and the 15-vs-17 entropy inventory
discrepancy.

### Factor totals

The Library calculates each factor's total itself, from the signal values and the
declared `aggregation`:

| Method | Total | Parameters |
| --- | --- | --- |
| `weighted_average` | Weighted mean of the signals | `weights`: one positive number for each signal, in declared order. Default 1. |
| `max` | Largest signal | none |
| `min` | Smallest signal | none |

The RFC leaves the method name open and gives these three as examples. A deployment
that names another method, or parameters its method does not define, is refused when
it is installed. The source may still report `measured_stress` beside `signals`. It must
then lie within 0 to 1 and match the calculated total at twelve decimal places, and
the calculated total is what counts. A `null` total does not match; leave the member
out instead. A total that the Library's 34-digit decimals cannot hold is rounded up
at twelve places.

### Declaration checks before a proof

`NativeCoreContext` and `NativePersonClaimsSource` apply the same complete
installation declaration check before proof production. A declaration alone
still cannot replace the separately authenticated, current boundary assessment.
The sealed environment assessment retains the exact checked dependency tuple
for subsequent audit composition.

The private relation-formation projection distinguishes a completed countersigned
witness from an authenticated `pending-objection`. In the latter, both
countersignature fields are absent together and an actual scoped objection is
required. Minting remains suspended pending human classification. Pre-mint callers
may supply no issued-grant time only for that pending state; it grants no direct
revocation authority. An issued grant's principal retains independent revocation,
while direct Relational counterparty revocation still needs the completed witness.
The Source authenticates identity, chronology and original objection evidence;
classification and actual mint suspension remain outside this calculation.

For a registered secondary endpoint, `InstalledCounterpartyHandBackVerifier`
checks a limited encrypted context alongside the separately valid full primary
hand-back. Its private `registered-counterparty-limited-context-v1` profile pins
the original hand-back profile and actual registry. The complete authenticated
redaction-policy bytes must hash to the original template's policy reference,
match its stable identity/subject/class and pre-grant registration, and preserve
the primary full tier. This avoids a template/policy digest cycle.

The selected rule carries exactly `action`, `reason_class` and
`attestation_references`. Reason class comes explicitly from `hand-back.reason`
(the pinned schema names that enum the reason class). The registered reference
rule is `all-primary-environment-attestations`, applied to the Source-authenticated
complete inventory from the exact original ciphertext. Future reference IDs are
not preselected at grant time. Secondary ciphertext, plaintext projection digest,
original hand-back, both profiles, original policy, operation and registered
principal/endpoint/key are independently matched. Distinct recipient principals,
endpoints and keys are a conservative restriction of this selected profile.

The Source must authenticate actual decryption/content, full original reference
inventory, current registry status and recipient custody, including that the
transporting agent cannot decrypt. The SDK never decrypts or delivers the bundle.
The result retains the opaque ciphertext, checked provenance and a secondary
delivery obligation; it contains no delivery-success assertion. Service must
perform and record delivery separately. Primary full context and the closed
hand-back wire remain unchanged. This profile requires an original registered
grant; it provides no bootstrap/fallback disclosure rule.

## Revised software profile declaration (2026-11-04)

The optional software adapter follows the pinned #131 proposal at
`652c06b68af7f6ee0785ab14399be68bc458843e`; it remains provisional.
It accepts only `ktp-software-substrate-decision-v1` and
`software-substrate-execution-v1`. Earlier unversioned artifacts are rejected.
A kinematic capacity veto requires `policyCode: KINETIC_CAPACITY_EXCEEDED`.
Issuance preflight and consumption use the same policy-code check.
A decision's `environmentalCapacity` must not exceed that of the geometry or that of
the live reading, and it must not say `capacityKnown: true` unless both do. When trust
has fallen since the decision was signed, request a new decision.

The consumer binds the complete current repair and ambient evidence that the
native evaluator used. `commit_conditions_bytes` carries both states
(`repair_state`, `ambient_state`) and the SHA-256 digest of the audit evidence
behind each (`repair_evidence_digest`, `ambient_evidence_digest`), so Service can
recheck them in its transaction. It still refuses a native evaluator with a
federation or normative demand policy, whose evidence it does not bind.

The private installed evidence profile now requires:

- `observation_time_resolution_ms: 1000`: this adapter selects whole-second
  observation ticks and safe integer Unix seconds, including artifact deadlines.
  Other resolutions are explicitly unsupported; timestamps are never truncated.
- `operation_classes`: a literal operation-ID to class mapping;
  `repair_dependent_classes`: the declared subset requiring an exercised repair
  path; `novelty_domains`: validated domain IDs by operation class.
- `supervision_participants`: required participant declarations for `assisted`
  and `regulated`. Each participant names `id`, `kind` (`human` or `automated`)
  and level `capability` (`consensus` or `approval`, respectively). An empty
  declaration makes that level unavailable.

The authenticated current Source context must include `requesting_principal`.
The request binding's `actor_id` names that requester and must equal the
authenticated operation's `subject`; `workload_id` must equal its executing
`actor`. The grant's delegating principal remains a separate role, checked by
the installed native grant and authority paths.

The authenticated supervision observation includes `available_supervision_levels`,
a distinct list drawn from installed nonempty participant declarations. A false
availability observation requires an empty list; a true observation requires at
least one reachable level. The Source must establish every required participant's
actual identity, authority, capability and current reachability; these declarations
and lists are scoped facts, not proof of live participants.

An operation assessment includes `novelty_domain` alongside `irreversibility`
and `novelty`. A missing or unmatched installed domain records an undefined
assessment. A declared conservative estimate may proceed only with capacity
marked unknown; it does not invent zero novelty or a known capacity.

False repair availability withholds repair-dependent classes. Stable and
metacognitive operations can remain conditionally eligible with unavailable
external supervision; assisted and regulated require their corresponding
installed reachable participants. Unknown capacity still imposes an assisted
floor. Native restrictions, prior vetoes and magnitude ceilings continue to bind.
Actual current condition loss, rather than a generic false availability bit,
determines whether the continuing invocation requires the software stop path.

A reachable supervisor has not agreed yet. When the software decision ends at a
middle level, the native result must hold [evidence that the supervision took
place](native-v3-evaluation.md#evidence-that-supervision-took-place) at that same
level. Otherwise the decision ends with `SOFTWARE_SUPERVISION_REQUIRED`. A
software decision can raise the level, so pass the final level to the native
evaluation as `minimum_supervision`. Both installed policies must declare the same
`supervision_participants`. `commit_conditions_bytes` carries the level and the
digests of the statements and of the current state, not the statements: they can
name a person. The signed decision does not list the statements, because they
follow the native result that the decision is bound to.
`InstalledSoftwareCheckpointVerifier.evaluate` asks for them again at each check.
The commit conditions also carry `live_reading`, the only place that names an input
which went silent after the geometry. These outcomes never independently authorize effects.

### A zone without hand-back

Leases, signed intent and the two audits belong to hand-back, which a zone may
decline. The software execution profile then still requires "the separately signed
readiness decision" and lets other prerequisites be omitted "only when installed
policy requires none".

`InstalledSoftwareReadinessVerifier` is the check for such a zone. It takes the
native evaluator itself in the place of a clearance verifier:

- It cannot be installed when the deployment declares `hand_back`, because that
  zone requires a lease.
- Its profile names the formula `native-readiness-software-consumption-v1`, and
  its `prerequisite_order` starts with `readiness`. The geometry carrier and the
  required adjudication gates follow, as above. It has no
  `clearance_profile_digest` and no `original_artifact_contract`.
- The native result must come from this evaluator, of this second, about this
  operation, and must end with `NATIVE_PREREQUISITES_VALID`. Otherwise the reason
  is `SOFTWARE_NATIVE_NOT_CLEAR`.
- An authority class that is mapped to `Relational` ends with
  `SOFTWARE_NATIVE_PREREQUISITES_UNSUPPORTED`. Such a step needs its own
  single-use grant. This check sees only the label in `authority_classes`, and no
  evidence of what an action does. So map every class with an action that changes a
  relation to `Relational`, whatever the class is called.
- The software evidence must carry no lease or intent.

Everything else is the same code as in the check with a lease: signature, bindings,
validity, capacity, ceilings, supervision and the history of holds.
`InstalledSoftwareDecisionIssuer` accepts either check as its `consumer`. The
result is a `SoftwareReadinessAssessment`. Its `commit_conditions_bytes` has no
`clearance_state`, `management_state` or `authority_state`, and it says nothing about
a hand-back. The checkpoint verifier and the stop resolver do not accept it.

## Optional consequential evidence #139

`InstalledConsequentialEvidenceVerifier` follows exact draft
`0e40c31305cc80779949c8a6fef5eb2cf3ca49f9`, with its retained schema and
29 contract/24 shape fixtures. It is a separate evidence assessment, never
ordinary authorization or target execution. Its installed private policy pins
zone, issuer/algorithm allowlists, source IDs and the states each may attest,
protected path, recovery boundary and maximum observation age.

`AuthenticatedConsequentialEvidenceContext` is an installed Source boundary.
It must supply independently authenticated actual request binding, original
observation/provenance bytes, scoped current signing keys, exact observed state
and marker, required protected interval, actual reservation correlation and
recorder evidence. The Source must authenticate the real observation and its
source; echoing a candidate into this context does not establish a fact.

The verifier binds the canonical complete signed consumption decision and actual
operation, requester/executor, parameters, destination and request fingerprint.
It checks safe integer Unix seconds, interval order, current Source validity,
observation freshness, exact canonical JWS payload/header and a real signature
under the installed evidence role (see [record signatures](#record-signatures)). Historical correlation does
not claim the consumed authorization is still valid.

A verified `withheld` record covering the complete protected path and required
interval may produce `reservation_release_candidate`; this is a reconciliation
condition, not a completed release. `dispatched`, `effect_confirmed`, `no_effect`
and `unknown` retain reservations. Target evidence must come from the installed
trusted target observer, not HTTP status, timeout, denial or signature alone.
The Service owns durable recorder/ledger changes, observation authentication,
atomic reservation release and actual target effects.


## Optional cumulative effect budget and release checks

`InstalledEffectBudgetVerifier` installs the private
`cumulative-effect-budget-v1` policy. This selected adapter uses one shared
aggregate scope covering every actor, resource and replica declared by its
Source. Units and maximum consequences are independent from the #131 scale.
It has cumulative accounting, no automatic resets and no automatic charge
expiry. Other accounting policies need their own installed adapter; no expiry
or reset is inferred. Its declaration requires replay domain, retention covering
the longest queued/retry/reconciliation/recovery window, recovery boundary,
tested target contract digest, bounded checkpoints/safe transition, abandonment
bound, recorder requirement and the exact evidence-verifier profile.

`AuthenticatedEffectBudgetContext` must authenticate the complete live persistent
inventory and protected checkpoint, including each reservation attempt, original
fingerprint and decision history, original reservation digest, accountable
evidence/disposition and protected interval. It supplies independently established
maximum requested effects and a conservative reservation, actual target revision
and current recorder availability. A candidate or scoped subset is not a complete
inventory. Backends must authenticate every released entry's non-dispatch record;
a `released` flag or a copied evidence digest does not supply that proof.

The verifier checks the exact actual request/fingerprint, sums every held/charged
reservation, preserves unresolved entries across recovery and returns restrictive
atomic conditions. A duplicate unresolved identity cannot dispatch again; a new
transport identity or refreshed proof cannot clear it. Every attempt keeps the
same canonical fingerprint. A retry after withheld requires the actual fresh
sealed evidence assessment, complete path/interval coverage, original reservation
and a decision digest retained in that attempt's history. Prior attempts remain
in the inventory. A deadline, reset, restart, no-effect result or Trust Score never
replenishes this selected cumulative budget.

`InstalledConsequentialReleaseVerifier` pins the exact budget and software
checkpoint graph. Every evaluation refreshes the actual existing native
association, readiness/authority/prerequisites and signed software decision before
checking the current budget/target/recorder. It preserves the prior budget
assessment across an intervening native denial for later continuity checks.
Positive results contain the complete native/software conditions and budget
compare/reserve/commit conditions, including protected ledger head/digest,
identity, fingerprint, consumed decision, exact destination, target revision and
contract, next attempt, units and shortest deadline. They never change E or the
profile result.

The caller must atomically compare the protected head, reject duplicate identity,
append the durable reservation and enforce all target/version/authority conditions
within the declared tested commit boundary. The SDK performs none of those writes,
returns `action_permitted = false` and never claims commit-time authorization was
established. Targets without the selected conditional-commit capability are
withheld. Actual queueing, scoped shared-state completeness, idempotency windows,
replica atomicity, target effects, observation and abandonment/reconciliation
scheduling remain consuming Service responsibilities.


A release preflight's `evidence_state` is always `unknown`, with
`observation_record_required = true`: approval or denial supplies no execution
observation. A retry's earlier non-dispatch assessment cannot be reused as the
new attempt's observation. The independent evidence verifier determines an
observed state; the Service must retain that original evidence and perform the
required recording. An emitted recording obligation is not a completed write.


## Person Root clarification refresh (2026-11-07)

The current #165/#201 drafts select the strongest single person instrument by
its terminator's standing. `InstalledRootVerifier` now requires the installed
Root authenticator to return `AuthenticatedRootInstrument.person_standing_bytes`
for an otherwise eligible person attestation. This private canonical Source
projection contains `instrument_digest`, `context_digest`, `subject`, `terminator`,
`standing`, `as_of`, `expires_at` and `anchor`. The digests bind the complete
original instrument and complete actual Root context, including receiving zone
and deployment. The Source must authenticate the actual institution standing
under that scope at the evaluation time, with its original evidence and anchor.
These fields are not additions to the signed Root/Trust Proof wire schemas.

For a sponsorship bond the authenticator also returns `sponsor_ial` and
`sponsor_commitments`, both as they stood when the bond was posted. KTP-IDENTITY
applies the stake limits and the available-standing rule to every sponsor, agent
or person. `sponsor_commitments` is the complete tuple of `BondCapital` values
for the sponsor's other bonds and residuals in every zone. An empty tuple
asserts that there were none. Without a tuple the bond is `unverifiable` and
gives no credit; if the stake exceeds what remains it is `invalid_instrument`.
A cross-zone bond uses the inventory of its selected sponsorship policy instead.

An ended bond still names the accountable sponsor of an agent, without credit, but
only if it was valid as posted. `RootAssessment.bond_terms_verified` tells which.
The Library checks an ended bond as it checks a current one, except for what the end
itself changed: the parties, the agent's stage, the stake, and the selected cross-zone
and sponsorship repair policies. A bond that a root opened over its breach limit is
void, so it never names a sponsor. Both policy Sources must therefore answer for an
ended bond too, and the authenticator must return the same two facts for one. What
cannot be confirmed establishes no sponsor.

Person scores use that standing directly; exposure and capacity still establish
applicable instrument validity but do not rank person instruments. Invalid,
expired, unavailable and zero-exposure instruments give no credit. A valid
institution standing of zero retains the current attestation and its zero Root
contribution; it is not relabeled missing. Exact ties use the complete instrument
digest and never candidate order. Software Root scoring remains unchanged.

`InstalledPersonStandingVerifier` now uses the private formula identifier
`signed-act-strongest-root-person-standing-v1` and supports concurrent current
person instruments. It independently matches the selected institution and score,
without summing instruments. Standing and person proof validity are bounded by
every current scoring fact, including a weaker competitor's expiry. Missing
person Root facts never fall back to exposure/capacity scoring or software
lineage fields. Source completeness, institution authority and measurements,
original signatures and actual ledger truth remain external responsibilities.

The retained PS13 case and a real signed person-proof regression exercise
terminator standings 80/90 with reversed exposure strengths, selecting 90 and
producing base standing 69. Mixed local/imported composition is a separate MAJOR
decision deferred beyond 3.0; no max/sum rule is inferred here.


### Who may open a bond, and when it closes

- **Sponsor:** a person, or an agent whose identifier is `agent:guarantor:` with
  generation 7 or higher (KTP-IDENTITY 8.3). Any other issuer is
  `invalid_instrument`. The authenticator still has to establish that the sponsor
  really was at that stage; the identifier alone does not show it.
- **Breaches:** a root that carries more unreconciled breaches than its published
  count cannot open a bond (KTP-REPAIR 5.2). Install
  `InstalledSponsorshipRepairVerifier` on the root verifier, for a bond on an agent
  and for a bond on a person. Without it, `InstalledStandingVerifier` and
  `InstalledPersonStandingVerifier` refuse the credit with
  `SPONSORSHIP_BREACH_POLICY_REQUIRED`, and an ended bond names no sponsor.
- **Which root:** the policy Source sets `root` to the bond's `root_person` or to its
  terminator's `reference`. The RFC does not say which of the two it means, so this
  package accepts both. It refuses the sponsoring agent, which is not a root.
- **Genesis:** a bond gives a genesis only if its sponsor could have posted it. Return
  `sponsor_ial` and `sponsor_commitments` on `AuthenticatedGenesisSponsorship` too.
- **Closure:** a bond closes at its expiry only if the subject committed no violation
  (KTP-IDENTITY 6.4). `BondCapital.violated` has no default, because the inventory
  has to say so. After a violation the sponsor's reserve stays until the subject
  reaches intrinsic standing 80, a sustained for-cause claim, or a closure that your
  source authenticates. The bond's credit still ends at its expiry.

### What a violation costs the sponsor

`InstalledSponsorObligationsVerifier` lowers a sponsor's own standing for what its
sponsored subjects did (KTP-IDENTITY 6.4). Install it as
`sponsor_obligations_verifier` on `InstalledStandingVerifier` and
`InstalledPersonStandingVerifier`.

- **Your source** returns every bond that the actor answers for in any zone, each with
  its signed penalty rate and its adjudicated violations. An empty list is a signed
  statement that there are none. A foreign zone's attestation can be the finding.
- **The amount** is severity × liable stake × penalty rate. The severities are
  `MINOR` 0.1, `MODERATE` 0.3, `SEVERE` 0.7 and `CRITICAL` 1.0. The total comes off
  E_base after every other ceiling, never below zero. The proof carries what is left
  as the ceiling `sponsor_penalty`, which no other source may supply.
- **Who needs it:** agents of generation 7 and higher, and every person, since only
  they can sponsor. Without it no proof is issued, and the evaluator returns
  `SPONSOR_OBLIGATIONS_REQUIRED`. A foreign agent is exempt, because its home zone
  assesses its penalties and exports the standing that is left.

`project_sponsor_obligations` also gives the standing that remains for new stakes.
`transfer_ancestral_liabilities` gives the liabilities that pass to the sponsor of a
sponsor that ceased to exist, at their current value. If no ancestor survives, record
them as attached to the lineage's External Root.

The RFC leaves these points open. This package chose the stricter reading:

- A penalty is not capped at the collateral half of the stake (KTP-CORE L18).
- The original stake is liable until the bond closes, and the residual after that.
- A refused for-cause claim costs the whole collateral half.
- A penalty does not expire. It ends when your source corrects its record.
- A sustained claim frees the sponsor from the violation it proves. List only
  violations that the sponsor still owes for.

## Software history and operation tier

Install a `software_source` on the native evaluator. Its `assess` method
receives the bound canonical operation and evaluation time. Return a current
`project_classified_native_core` projection and the operation class selected
by trusted product policy. Use `InstalledStandingVerifier` with
`require_resilience_history=True` and supply the complete authenticated
applicable attestation history, or
[its total](native-v3-evaluation.md#the-total-of-a-long-history). Better, let the Library verify the
[attestations against the agent's own records](native-v3-evaluation.md#resilience-attestations).
The gate rejects absent history, mismatched
operation or deployment evidence, and actions above the current or signed
tier. The source must authenticate the underlying records and classification.

The existing modeled Service example requires this source before it can
return valid software prerequisites with this Library revision.

A score of 85 does not open Admin by itself. KTP-ENFORCE 5.1.1 also asks for a
risk below 0.10, generation 7 or higher, and a zone Mass Ceiling of at least 95.
The evaluator checks all of them twice: in the signed proof and in the live
reading. Without an installed ceiling it is unknown, and every Admin action is
refused with `SOFTWARE_TIER_RESTRICTED`. A person needs the risk
condition but not the generation or zone condition; pass the measured risk as
`zone_risk` to `assess_person_tier_and_capacity`.
That function reports `TRUST_INSUFFICIENT` when a person has no operational trust
left, even for an act without risk. It checks capacity before the tier, so an act that
fails both is `TRUST_INSUFFICIENT`. It accepts all five signed act kinds. A
contested decision depends on neither check, because KTP-CORE 5.1.1 never makes
standing a condition for explanation, correction or review. Pass `None` for its
measurements; the function reads none of them and reports `None` for the tier and capacity.

Three points follow this Library's reading, because the RFC is not settled:

- `Read (sensitive)` covers credentials, keys and PHI. KTP-ENFORCE gives Analyst
  "Read (all)" in its capability matrix, but its tier descriptions bar both Analyst
  and Operator from credentials. This Library follows the bar and requires Admin for
  the whole class, so personal data in this class needs Admin too.
- "Extensive Proof of Resilience" has no number, so nothing checks it beyond the
  score's own resilience share.
- KTP-CORE limitation L20 says the recommended zone ceilings of 92 and 90 leave
  no software Admin in those zones. This Library keeps the limit of 95.

## The zone's Mass Ceiling

KTP-ENFORCE says every zone MUST define a Mass Ceiling: the most E_base that one
agent may hold. The RFC's deployment profile has no field for it, so install one
`InstalledZoneMassCeiling(zone_id, ceiling)` in three places:

- as `zone_mass` on `InstalledStandingVerifier`, which caps E_base and puts the
  ceiling in the proof. The standing source can no longer supply it.
- as `zone_mass` on `InstalledNativeEvaluationVerifier`, which refuses a live
  reading under any other value.
- as `zone_mass` in the proof policy's `required_ceilings`, so that a proof without
  it is `TP_INVARIANT`. Construction fails if the values differ.

If it is missing, `NativeEvaluationResult.settings_missing` names
`zone_mass_ceiling`. Record that with the decision. This package reports it and
refuses only Admin, and never fills in a value that the RFC recommends.

`NativeStandingAssessment.mass_review_required` tells you that only this ceiling
holds an agent down. KTP-ENFORCE flags such an agent for mass review, which stays
with the product. The ceiling does not apply to a person's own standing.

## Standard threshold participation evidence

A Level 2 readiness decision verifier requires an `InstalledThresholdPolicy`.
Construction fails without one, because KTP-CRYPTO requires threshold signatures
for Trust Proof issuance at Standard. The policy pins a named
profile, membership and signer minimum. Standard requires at least two
signers and three enrolled members. Its trusted provider verifies
participation under independently installed keys and returns evidence for the
exact request, compact proof, readiness attestation and decision digests at
the current evaluation time. Library checks binding, freshness and distinct
installed members, then caps the result's expiry by that evidence.

A policy without an authenticated participation result fails closed. Only a
Level 1 verifier may omit the policy; it reports classical artifact
verification. The threshold source is the integration boundary for a reviewed
threshold implementation. A modeled source establishes Library behavior and
needs an interoperable provider run before supporting a Standard claim.

### FROST Ed25519 provider

Build the optional verification bridge and run its 2-of-3 interoperability
check from the Library checkout:

```sh
cargo build --locked --manifest-path tools/frost-ed25519-verifier/Cargo.toml --bins --examples
python -m pip install '.[v3-proofs]'
python tools/frost-ed25519-verifier/check_interoperability.py
```

Use `install_frost_ed25519_policy` from
`kinetic_trust_library.v3.frost_ed25519` and pass the result as
`threshold_policy` to `InstalledReadinessDecisionVerifier`. Install the
absolute verifier executable path, serialized FROST public-key package, and
member-to-FROST-identifier mapping through trusted configuration. The source
fetches a signing package and labeled shares for the binding. Signers sign
the bytes returned by `frost_participation_message`, which include the
profile, artifact digests, evaluation time and evidence expiry.

The bridge checks the enrolled identifiers and configured minimum against
the public-key package, verifies each share with its enrolled verifying
share, and verifies aggregation. The interoperability check also verifies
the resulting aggregate with Python's Ed25519 verifier. Live enrollment,
key custody, transcript collection, and an actual Standard deployment claim
require separate operational evidence.

## Record signatures

Decision Geometry carriers, software decisions and action evidence are signed
records that travel beside the Trust Proof. The deployment's digest algorithm
sets which keys may sign them:

| Digest algorithm | Accepted keys |
| --- | --- |
| SHA-256 | ES256 (P-256), ES384 (P-384), EdDSA (Ed25519 or Ed448) |
| SHA-384 | ES384 (P-384), EdDSA (Ed448) |

Level 3 requires both the SHA-384 digests and the stronger keys. The RFC also allows
SHA-384 at the lower levels, where it does not ask for these keys. These interfaces
do not know the level, so the Library requires the stronger keys whenever the digests
are SHA-384.

An algorithm list that does not fit is refused at installation. A key on the wrong
curve is refused when it is used. The software signature profile also names its
curves through its formula: `software-decision-es256-ed25519-v1` for P-256 and
Ed25519, and `software-decision-es384-ed448-v1` for P-384 and Ed448. A SHA-384
deployment must install the second one.

KTP-CRYPTO also asks for hybrid signatures at Level 3. The RFC does not say how
these records carry one, so this Library supplies hybrid signatures for the Trust
Proof only.

## Revoked proofs

An Oracle can revoke a Trust Proof before it expires. Install `revocation_source`
on `InstalledProofVerifier`. The verifier calls it with the proof's `issuer`,
`zone` and `jti` and with `evaluated_at`, and expects an `AuthenticatedProofStatus`
for exactly that proof and time. A proof that was never revoked is answered with
`revoked=False`, even if the source has not seen it before.

- A revoked proof fails stage 7 with `TP_PROOF_REVOKED`. The issuer checks this
  too, before it signs.
- A missing, stale or mismatched answer fails with `TP_REVOCATION_STATE`, because
  Trust Proof section 4 says missing revocation state MUST prevent use.
- `InstalledNativeEvaluationVerifier` refuses every action with
  `PROOF_REVOCATION_REQUIRED` when its proof verifier has no source. A proof
  verifier used alone, without a source, checks no revocation.

The RFC publishes no stage reason for a revoked proof. Both reasons are this
package's own and come after every published check of stages 1 to 7. The source
authenticates the Oracle's list, and must keep an entry until the proof expires.
Broadcasting a revocation, telling the agent and logging it stay with the product.

## Hibernation

A score below 22 puts an agent in Hibernation, where only a heartbeat may pass.
Leaving it takes 24 or more for at least 60 seconds without a Soul veto. One score
cannot show that, so keep one `HibernationState` per agent and zone:

- Start a new agent with `HibernationState(False, None, <now>)`.
- Call `advance_hibernation` at every reading and store its answer. Pass
  `effective_trust=None` when the score could not be measured.
- Install `hibernation_source` on `InstalledNativeEvaluationVerifier`. It receives
  `actor`, `zone` and `evaluated_at` and returns an `AuthenticatedHibernationState`
  with the last stored state. It vouches that no later reading was below 22.
- The evaluator advances the state itself. Store `NativeEvaluationResult.hibernation`
  when it is not None, also after a refusal. A score below 22 is reported whatever else
  stops the action, and a score that interrupts a recovery too. A better score is
  reported only when every check before the score has passed.

An agent still in Hibernation gets `SOFTWARE_HIBERNATING` for anything but a
heartbeat. Without a source the reason is `HIBERNATION_POLICY_REQUIRED`, and with
an unusable answer `HIBERNATION_UNAVAILABLE`.

Times are whole seconds. A difference of 60 can hide a little less than a minute, so
the minute ends at 61.
The RFC does not define "sustained". Here, two readings more than 10 seconds apart
start the minute again, because that is the longest life of a Trust Proof. The
RFC's optional two-point hysteresis at the other tier boundaries is not applied.
This covers software only, as the RFC's text does.

## Trust velocity

Trust velocity (dE/dt) is the change of `e_trust` in points per second. A negative
value means that conditions get worse. It is telemetry and never changes a decision.

- **In a proof:** give `NativeCoreClaimsSource` the agent's last earlier score as
  `previous_measurement`. The proof then carries `ktp.de_dt`. Take the score from
  your own authenticated record of issued proofs: its `e_trust` and `iat`.
- **In a refusal:** KTP-CORE 8.3 requires it when an action exceeds an agent's
  capacity. Read `NativeEvaluationResult.trust_velocity`. It runs from the signed
  score to the live one, or gives the proof's own value when there was no live one.
- **Without a value:** a first proof, a proof with no score, and two scores of the
  same second have none. Neither the proof nor the property invents a zero.
- **A person** has no trust velocity.

`calculate_trust_velocity` compares two scores of the same agent, zone and
deployment only, and rounds down at the twelfth decimal place. The outward claims
source for egress must not get a previous measurement, because that disclosure
profile leaves telemetry out.

## Live proof keys and rotation

An Oracle signing key may be valid for at most two calendar years: until the same
UTC date and time two years after `not_before`. A key that starts on 29 February ends
by 28 February. That leap-day rule is this Library's choice. A proof signed
with a longer-lived key is refused as `TP_TIME`, and a trajectory attestation as
`TRAJECTORY_INVALID`. Agent keys have no such limit: they follow the agent.

An installed proof verifier can take a `key_source` and an empty static key
object. The source returns `AuthenticatedProofKeys` for the requested issuer,
zone, and evaluation time. Include old and new verification keys during an
approved overlap. Identify the active signing key separately with
`signing_kid`. Issuance checks that selection before calling the signer.
Each verification, including readiness's proof recheck, resolves the
current inventory. Missing, stale, or out-of-scope inventories cannot fall
back to static keys. Existing key role, validity, and revocation checks
still apply.

The source authenticates the registry and applies the deployment's rotation,
overlap, and revocation policy. The signer owns key custody. This interface
supports ordinary verification during rotation. Level 3 readiness requires SHA-384 request association, a live hybrid proof
policy, and an installed Level 3 threshold policy with at least three signers
and five enrolled members.

An Ed448 proof uses JOSE EdDSA with an independently installed Ed448 curve
selection. The hybrid policy uses a detached ML-DSA-65 companion over the
complete compact proof, with context `KTP-NATIVE-PROOF-HYBRID-MLDSA65-V1`.
Install the paired public key in the live Oracle key record. This Library
profile leaves the canonical JWS format intact and requires both signatures.
The readiness signatures themselves are classical Ed448 or ES384. Run the
Level 3 fixture with `KTP_FROST_TEST_TOOLS` pointing at the built FROST
debug tools directory to exercise real 3-of-5 participation. The fixture
tests old-key overlap, revocation, and new-key acceptance. Deployment key
custody and broader Full conformance require separate evidence.
