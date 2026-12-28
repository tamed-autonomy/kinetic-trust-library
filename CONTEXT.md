# Kinetic Trust Library

This context defines the project language for the deterministic Python Library
that implements immutable KTP releases. Product infrastructure, operational
policy, and enforcement remain outside this context.

KTP remains a reusable Library: it owns deterministic evaluation, immutable
protocol values, Trust Proof operations, and the interfaces that a product's
sources and signers fill in. Products own sensing, evidence acquisition,
storage, keys and key life cycle, transport, failure handling, retries, human
interaction, action, and enforcement. Products also own ingress and body size,
decoder depth, collection cardinality, concurrency, deadlines, and availability
controls. The limits inside the Library are not a universal resource quota.

The current `3.0.0.dev0` build implements against KTP `v3.0.0` at commit
`34408d4a77834fa32fec87c9dc5ce484b06401ba`. It holds no 2.1 code; the `v2.1.0`
tag keeps that release.
Kinetic Trust Library and Kinetic Trust Service share a `major.minor`
compatibility series that follows the implemented KTP RFC series; patch versions
advance independently for each component. Package patch releases do not change
the independently pinned KTP specification tag or commit.

The tested support set is CPython 3.11 through 3.15. The official KTP test files
protect protocol behavior, including exact protocol bytes; they do not establish
package provenance or application conformance.

## Language

**KTP Library**:
The reusable Python implementation artifact. It implements selected,
explicitly declared KTP specification semantics without becoming a deployed
Oracle, PDP, PEP, or complete product.
_Avoid_: Core, KTP deployment, official SDK

**KTP-Core**:
The official KTP Core Specification and the protocol semantics implemented by
the Library. It is not the umbrella software artifact.
_Avoid_: Library, Service

**KTP Service**:
The replaceable composition package that joins an installed policy to one
request, in the right order, with caller-supplied sources. It cannot weaken or
reinterpret Library semantics.
_Avoid_: Product, Core, PEP

**Product**:
The consuming application or deployment that owns external facts, operational
policy, failure handling, storage, transport, enforcement, and human
interaction.
_Avoid_: Library, Service

**Core Capacity Result**:
The exact KTP-Core comparison of action demand with Effective Trust. Equality
is within Core capacity; this fact does not itself instruct a product to act.
_Avoid_: Envelope decision, product permission

**Kinetic Envelope Result**:
The separate supervision, tightening, constraint, and rationale result defined
by the Kinetic Envelope specification. It may constrain an action that remains
within Core capacity.
_Avoid_: Core Capacity Result, enforcement action

**Deployment Profile**:
The complete, versioned declaration that gives KTP calculations one exact and
reproducible meaning for a deployment.
_Avoid_: Runtime settings, product configuration

**Context Signal**:
A catalogue-defined observation that a Deployment Profile selects as evidence
for a Risk Factor.
_Avoid_: Risk Factor, decision input

**Risk Factor**:
One of the five weighted inputs to environmental risk, each derived from declared
Context Signals using one profile-bound aggregation and weight.
_Avoid_: Domain factor policy, sensor value

**Moment Criticality**:
How much this exact moment raises what an action demands. In KTP v3 it is part of
action demand and is not a Risk Factor.
_Avoid_: Sixth risk factor, moment signal

**Risk Domain**:
One of Node, Neighborhood, or Global, identifying the scope in which evidence
for a Risk Factor is observed.
_Avoid_: Separate risk model

**Risk Context**:
The five factor stresses consumed by the authoritative risk calculation and
carried by a Trust Proof.
_Avoid_: Factor matrix, domain trace

**Authoritative Risk**:
The single environmental risk value calculated from the five values in the Risk
Context under one Deployment Profile.
_Avoid_: Risk per domain

**Soul Veto**:
The sovereignty result evaluated before risk aggregation and kept outside the
five weighted Risk Factors. An unanswered query counts as a veto.
_Avoid_: Another risk factor

**Installed checker**:
A Library class named `Installed...` that holds one installed policy and its
sources, and checks each request against them. A request never selects its own
policy.
_Avoid_: Validator with options, request configuration

**Enforcement Point**:
A product-owned mechanism that applies an evaluation result to a real action.
The Library and Service supply decision data but are not Enforcement Points.
_Avoid_: Library PEP, Service PEP

**Source**:
A product-owned object that an installed checker asks for facts: a registry, a
key list, a sensor adapter or a history. It says when it has no answer.
_Avoid_: Library data store, cache

**Authenticated value**:
A Library class named `Authenticated...` that a source returns after it has
checked where the facts came from. The class does not perform that check.
_Avoid_: Proof of authenticity, trusted request field

**Decision Geometry**:
The signed, reproducible record of how one decision was reached, defined by the
KTP Decision Geometry specification. It asserts no storage, action or
enforcement.
_Avoid_: Trajectory record, storage receipt

**Trajectory record**:
The signed record of an act after it happened, linked to the record before it.
Checking one says nothing about where it is stored or whether later records
exist.
_Avoid_: Decision Geometry, append receipt

**Proof is not permission**:
A Trust Proof attests evaluated claims. It does not assert acceptance, action
execution, enforcement, storage, or persistence.
_Avoid_: Approval token, proof of execution
