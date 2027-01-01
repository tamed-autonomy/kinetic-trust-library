"""Who may use Admin, who may sponsor, and who may ask an agent to act."""
from decimal import Decimal
from importlib.util import find_spec
import unittest
from unittest import mock

from kinetic_trust_library.errors import ValidationError
from kinetic_trust_library.v3.person_action import assess_person_tier_and_capacity
from kinetic_trust_library.v3.trust_tier import software_trust_tier, tier_allows_action

INSTALLED = all(find_spec(n) for n in ("rfc8785", "jsonschema", "cryptography"))


class AdminConditionTests(unittest.TestCase):
    """KTP-ENFORCE 5.1.1: a score of 85 is one of four conditions."""

    GOOD = dict(risk="0.09", generation=7, zone_ceiling=95)

    def test_software_needs_every_admin_condition(self):
        self.assertEqual(software_trust_tier(85, **self.GOOD), "admin")
        for name, value in (("risk", "0.10"), ("risk", "0.2"), ("risk", None), ("generation", 6),
                            ("zone_ceiling", "94.9"), ("zone_ceiling", None)):
            with self.subTest(condition=name, value=value):
                self.assertEqual(software_trust_tier(90, **dict(self.GOOD, **{name: value})), "operator")

    def test_conditions_do_not_change_lower_tiers(self):
        unmet = dict(risk=None, generation=0, zone_ceiling=None)
        for score, tier in ((84, "operator"), (72, "operator"), (58, "analyst"), (22, "observer"), (21, "hibernation")):
            self.assertEqual(software_trust_tier(score, **unmet), tier)

    def test_reading_credentials_needs_admin(self):
        """The RFC contradicts itself here. The Library takes the stricter text."""
        for tier in ("analyst", "operator"):
            self.assertFalse(tier_allows_action(tier, "Read (sensitive)"))
        self.assertTrue(tier_allows_action("admin", "Read (sensitive)"))

    def test_person_needs_stable_conditions_but_no_lineage(self):
        def check(**risk):
            return assess_person_tier_and_capacity(
                effective_trust=90, operational_e=99, action_risk=95, action_class="Admin (infra)", **risk)
        self.assertIsNone(check(zone_risk="0.09").veto_reason)
        self.assertEqual(check(zone_risk="0.10").veto_reason, "TIER_RESTRICTION")
        self.assertEqual(check().veto_reason, "TIER_RESTRICTION")


@unittest.skipUnless(INSTALLED, "install v3-proofs")
class InstalledAdminTests(unittest.TestCase):
    def evaluate(self, *, stress=0, live_stress=None, ceiling=95, generation=7, live_generation=None, silent=None):
        from kinetic_trust_library.v3.passed import Calculated
        from kinetic_trust_library.v3.software_por import SoftwareResilience
        from tests.unit.core._v3_native_fixture import NativeDeployment
        from tests.unit.core._v3_supervision_fixture import Supervising

        def light(deployment):
            """Let the silent input weigh so little that even its highest stress keeps R below 0.10."""
            factors = deployment["risk_factors"]
            factors["evidence_density"]["weight"] += factors[silent]["weight"] - .06
            factors[silent]["weight"] = .06
        installed = NativeDeployment(generation=generation, edit=None if silent is None else light)
        installed.attest()
        if silent is not None:
            policy = installed.supervision = Supervising(installed.operation, installed.deployment)
            installed.supervision_evidence = dict(supervision_statements=policy.statements("assisted"))
        installed.stress = dict.fromkeys(installed.deployment["risk_factors"], stress)
        if live_stress is not None:
            installed.live_stress = dict.fromkeys(installed.stress, live_stress)
        if silent is not None:
            installed.live_stress = {silent: None}
        installed.zone_mass = ceiling
        installed.live_generation = live_generation
        installed.action_class = "Admin (infra)"
        # Admin takes millions of recorded acts. Model their score, not each act.
        extensive = SoftwareResilience(Decimal(10**7 - 1), Decimal(70), Decimal("0.95"))
        # Nor may the real score of these few acts be known already, or this one stay.
        standing = "kinetic_trust_library.v3.installed_standing"
        with (mock.patch(f"{standing}.score_software_resilience", return_value=extensive),
              mock.patch(f"{standing}._SCORES", Calculated())):
            result = installed.evaluate()
        self.assertGreaterEqual(float(installed.core_trust(result)), 85)
        return result.reason

    def test_admin_action_with_every_condition(self):
        self.assertEqual(self.evaluate(), "NATIVE_PREREQUISITES_VALID")

    def test_an_estimate_does_not_show_stable_conditions(self):
        """Its risk is .06, below the limit. But nobody has measured that."""
        self.assertEqual(self.evaluate(silent="attestation_coverage"), "SOFTWARE_TIER_RESTRICTED")

    def test_admin_action_is_refused_when_one_condition_fails(self):
        for changes in (dict(stress=0.1), dict(stress=0.1, live_stress=0), dict(live_stress=0.1), dict(ceiling=94), dict(ceiling=None),
                        dict(generation=6)):
            with self.subTest(**changes):
                self.assertEqual(self.evaluate(**changes), "SOFTWARE_TIER_RESTRICTED")
        # A live record of another generation does not even describe the proof's agent.
        self.assertEqual(self.evaluate(live_generation=6), "SOFTWARE_CORE_BINDING")


@unittest.skipUnless(INSTALLED, "install v3-proofs")
class SponsorTests(unittest.TestCase):
    """KTP-IDENTITY, Sponsorship binding: the sponsor claim equals a validated bond's sponsor."""

    SPONSOR = "agent:guarantor:7gen:acme:0001"

    def sponsored(self):
        from tests.unit.core._v3_native_fixture import NativeDeployment
        installed = NativeDeployment(generation=2)
        installed.bond(self.SPONSOR)
        return installed

    def ended(self, action):
        """Sponsor whose bond is authentic but gives no credit now."""
        from kinetic_trust_library.v3.root_lifecycle import RootLifecycleEvent
        import hashlib
        import rfc8785
        installed = self.sponsored()
        if action == "expired":
            installed.instrument["end_time"] = 1000
            return installed
        bond = "sha256:" + hashlib.sha256(rfc8785.dumps(installed.instrument)).hexdigest()
        installed.instrument_events = (RootLifecycleEvent(
            "sha256:" + "1" * 64, bond, installed.operation["actor"], 950, action),)
        return installed

    def test_current_bond_establishes_the_sponsor(self):
        self.assertEqual(self.sponsored().evaluate().reason, "NATIVE_PREREQUISITES_VALID")

    def test_ended_bond_still_names_the_sponsor_without_credit(self):
        """The RFC's lapse state: accountable, no root credit, capped at 70."""
        for action in ("expired", "withdraw_for_cause"):
            with self.subTest(action=action):
                installed = self.ended(action)
                self.assertIsNone(installed.roots().selected)
                self.assertEqual(installed.evaluate().reason, "NATIVE_PREREQUISITES_VALID")

    def test_sponsor_without_a_matching_bond_is_refused(self):
        def no_bond(installed):
            installed.instrument = None
        def another_sponsor(installed):
            installed.sponsor = "person:nobody"
        def bond_for_another_agent(installed):
            installed.instrument["subject"] = "agent:sponsored:acme:other:0002"
        for change in (no_bond, another_sponsor, bond_for_another_agent):
            for start in (self.sponsored, lambda: self.ended("expired")):
                with self.subTest(change=change.__name__), self.assertRaises(ValidationError):
                    installed = start()
                    change(installed)
                    installed.evaluate()

    def test_receiver_refuses_a_sponsor_that_its_bond_contradicts(self):
        import json
        import rfc8785
        installed = self.ended("expired")
        installed.evaluate()
        claims = json.loads(installed.issued.payload_bytes)
        receives = installed.proof_verifier(installed.roots()).root_verifier
        self.assertTrue(receives(rfc8785.dumps(claims), 1000))
        claims["ktp"]["sponsor"] = "person:nobody"
        self.assertFalse(receives(rfc8785.dumps(claims), 1000))

    def test_receiver_uses_an_invalid_bond_only_against_a_claim(self):
        """No sponsor is established by a bond above the stake limit, but it does name one."""
        import json
        import rfc8785
        installed = self.ended("expired")
        installed.evaluate()
        claims = json.loads(installed.issued.payload_bytes)
        claims["ktp"]["root_instrument"]["reason"] = "invalid_instrument"
        installed.instrument.update(end_time=2000, inputs=dict(sponsor_e_base=80, stake_percentage=60))
        def receives(sponsor):
            claims["ktp"]["sponsor"] = sponsor
            return installed.proof_verifier(installed.roots()).root_verifier(rfc8785.dumps(claims), 1000)
        self.assertTrue(receives(self.SPONSOR))
        self.assertFalse(receives("person:nobody"))
        # A bond for another agent, or from the agent itself, says nothing here.
        for change in (dict(subject="agent:sponsored:acme:other:0002"), dict(issuer=installed.operation["actor"])):
            with self.subTest(**change):
                installed.instrument.update(change)
                self.assertTrue(receives("person:nobody"))
                installed.instrument.update(subject=installed.operation["actor"], issuer=self.SPONSOR)
        installed.instrument["inputs"]["stake_percentage"] = 60
        with self.assertRaises(ValidationError):
            installed.evaluate()

    def test_an_invalid_bond_adds_no_sponsor_to_a_validated_one(self):
        import json
        import rfc8785
        from kinetic_trust_library.v3.assessed_root_selection import select_assessed_roots
        installed = self.ended("expired")
        installed.evaluate()
        claims = json.loads(installed.issued.payload_bytes)
        validated = installed.roots()
        installed.instrument.update(id="bond-2", issuer="agent:guarantor:7gen:other:0002", end_time=2000,
            inputs=dict(sponsor_e_base=80, stake_percentage=60))
        held = select_assessed_roots(validated.candidates + installed.roots().candidates, algorithm="sha256",
            context_bytes=validated.context_bytes, evaluated_at=validated.evaluated_at)
        receives = installed.proof_verifier(held).root_verifier
        self.assertTrue(receives(rfc8785.dumps(claims), 1000))
        claims["ktp"]["sponsor"] = "agent:guarantor:7gen:other:0002"
        self.assertFalse(receives(rfc8785.dumps(claims), 1000))

    def test_a_bond_that_has_not_begun_establishes_no_sponsor(self):
        for change in (dict(), dict(chain_length=12), dict(chain_length=None)):
            with self.subTest(**change):
                installed = self.sponsored()
                installed.instrument.update(change)
                if change:
                    self.assertEqual(installed.evaluate().reason, "NATIVE_PREREQUISITES_VALID")
                installed.instrument["start_time"] = 1500
                with self.assertRaisesRegex(ValidationError, "sponsor"):
                    installed.evaluate()

    def test_an_ended_or_undeclared_bond_with_invalid_terms_establishes_no_sponsor(self):
        """The reason a bond gives no credit says nothing about its other terms."""
        states = dict(expired=dict(end_time=1000), undeclared=dict(chain_length=None), too_long=dict(chain_length=12))
        invalid = dict(
            lifetime=dict(start_time=900, end_time=800),
            stake=dict(inputs=dict(sponsor_e_base=80, stake_percentage=60)),
            standing=dict(inputs=dict(sponsor_e_base=101, stake_percentage=20)),
            no_stake=dict(inputs=dict(sponsor_e_base=80)),
            accountable_person=dict(issuer="person:sponsor", root_person="person:another"))
        for state, ended in states.items():
            for name, terms in invalid.items():
                with self.subTest(state=state, terms=name):
                    installed = self.sponsored()
                    installed.instrument.update(ended)
                    self.assertEqual(installed.evaluate().reason, "NATIVE_PREREQUISITES_VALID")
                    installed.instrument.update(terms)
                    installed.sponsor = installed.instrument["issuer"]
                    with self.assertRaisesRegex(ValidationError, "sponsor"):
                        installed.evaluate()

    def test_an_ended_bond_that_the_sponsor_could_not_cover_establishes_no_sponsor(self):
        from kinetic_trust_library.v3.sponsorship_capital import BondCapital
        for change in (dict(sponsor_commitments=(BondCapital("bond-0", 75, 0, 1, 800, 3000, violated=False),)),
                       dict(sponsor_commitments=None), dict(sponsor_ial=1)):
            with self.subTest(**change):
                installed = self.ended("expired")
                self.assertEqual(installed.evaluate().reason, "NATIVE_PREREQUISITES_VALID")
                installed.posting.update(change)
                with self.assertRaisesRegex(ValidationError, "sponsor"):
                    installed.evaluate()

    def test_a_sound_bond_that_this_zone_does_not_accept_establishes_no_sponsor(self):
        """A bond from another zone needs a cross-zone policy, whatever its own terms."""
        import json
        import rfc8785
        from kinetic_trust_library.v3.assessed_root_selection import select_assessed_roots
        from kinetic_trust_library.v3.installed_root import AuthenticatedRootInstrument, InstalledRootVerifier
        from kinetic_trust_library.v3.native_proof_profile import RootProofBinding
        from tests.unit.core._v3_breach_policy import breach_policy
        installed = self.sponsored()

        class Registry:
            def verify(self, evidence, **kwargs):
                return AuthenticatedRootInstrument(evidence, (), issuer_zone="zone:home", sponsor_ial=3, sponsor_commitments=())

        home, named = dict(receiving_zone="zone:home"), {self.SPONSOR}
        for change, end_time, reason, sponsors in (
                (home, 2000, None, named), (home, 1000, "expired", named),
                (dict(receiving_zone="zone:other"), 2000, "invalid_instrument", set()),
                (dict(receiving_zone="zone:other"), 1000, "expired", set()),
                (dict(home, generation=5, lineage="independent"), 1000, "expired", set()),
                (dict(home, lineage="independent"), 1000, "expired", set()),
                (dict(home, generation=3), 1000, "expired", set()),
                (dict(home, proof_sponsor="agent:guarantor:7gen:other:0002"), 1000, "expired", set()),
                (dict(home, subject_profile="person"), 1000, "expired", set())):
            with self.subTest(end_time=end_time, **change):
                installed.instrument["end_time"], receiving_zone = end_time, change["receiving_zone"]
                facts = dict(evaluated_at=1000, context_bytes=rfc8785.dumps(
                    dict(json.loads(installed.roots().context_bytes), **change)))
                policy, _ = breach_policy(installed.instrument, deployment=installed.deployment, zone="zone:home")
                candidate = InstalledRootVerifier(Registry(), "sha256", policy).evaluate(
                    rfc8785.dumps(installed.instrument), **facts)
                self.assertEqual(json.loads(candidate.projection_bytes).get("reason"), reason)
                self.assertEqual(candidate.bond_terms_verified, bool(sponsors))
                held = select_assessed_roots((candidate,), algorithm="sha256", **facts)
                self.assertEqual(RootProofBinding(held, receiving_zone, reason).bonded_sponsors(), sponsors)

    def test_an_unreadable_instrument_does_not_break_a_proof_without_credit(self):
        import json
        import rfc8785
        from kinetic_trust_library.v3.assessed_root_selection import select_assessed_roots
        installed = self.ended("expired")
        installed.evaluate()
        claims = json.loads(installed.issued.payload_bytes)
        held = installed.roots()
        installed.instrument_bytes = b"{not json"
        unreadable = select_assessed_roots(held.candidates + installed.roots().candidates, algorithm="sha256",
            context_bytes=held.context_bytes, evaluated_at=held.evaluated_at)
        self.assertTrue(installed.proof_verifier(unreadable).root_verifier(rfc8785.dumps(claims), 1000))

    def test_every_ended_state_still_names_the_sponsor(self):
        from kinetic_trust_library.v3.root_lifecycle import RootLifecycleEvent
        for finding in ("rejected", "sustained", "misattestation"):
            with self.subTest(finding=finding):
                installed = self.ended("withdraw_for_cause")
                claim = installed.instrument_events[0]
                installed.instrument_events += (RootLifecycleEvent(
                    "sha256:" + "2" * 64, claim.instrument_digest, claim.subject, 960, "finding",
                    claim_digest=claim.digest, finding=finding),)
                self.assertIsNone(installed.roots().selected)
                self.assertEqual(installed.evaluate().reason, "NATIVE_PREREQUISITES_VALID")

    def test_agent_cannot_sponsor_itself(self):
        from kinetic_trust_library.v3.trust_proof_invariants import _invariants_hold
        installed = self.sponsored()
        installed.evaluate()
        import json
        claims = json.loads(installed.issued.payload_bytes)
        facts = dict(expected_subject=claims["sub"], expected_zone=claims["ktp"]["zone"], required_ceilings={})
        self.assertTrue(_invariants_hold(claims, **facts))
        claims["ktp"]["sponsor"] = claims["sub"]
        self.assertFalse(_invariants_hold(claims, **facts))


@unittest.skipUnless(INSTALLED, "install v3-proofs")
class PersonRequestTests(unittest.TestCase):
    """KTP-ENFORCE, Enforcement Flow: a missing human policy denies the affected request."""

    OTHER_AGENT = "agent:independent:4gen:acme:0002"

    def requested_by(self, requester="person:alice", *, installed=True, **options):
        from tests.unit.core._v3_native_fixture import NativeDeployment
        deployment = NativeDeployment(requester=requester, **options)
        if installed:
            deployment.require_human_eligibility()
        return deployment

    def test_person_request_without_a_policy_is_refused(self):
        result = self.requested_by(installed=False).evaluate()
        self.assertEqual((result.reason, result.supervision, result.expires_at), ("HUMAN_POLICY_REQUIRED", "silent_veto", None))
        self.assertIn("human_eligibility", result.checks_not_installed)

    def test_unidentified_requester_is_treated_as_a_person(self):
        self.assertEqual(self.requested_by("urn:fixture:someone", installed=False).evaluate().reason, "HUMAN_POLICY_REQUIRED")

    def test_software_requesters_need_no_human_policy(self):
        actor = self.requested_by(installed=False).operation["actor"]
        self.assertEqual(self.requested_by(actor, installed=False).evaluate().reason, "NATIVE_PREREQUISITES_VALID")
        for requester in (self.OTHER_AGENT, "urn:fixture:scheduler"):
            with self.subTest(requester=requester):
                declared = self.requested_by(requester, installed=False)
                # KTP-CORE: dispatch uses an authenticated principal type, "not a request label".
                self.assertEqual(declared.evaluate().reason, "HUMAN_POLICY_REQUIRED")
                declared.software_requesters = (requester,)
                self.assertEqual(declared.evaluate().reason, "NATIVE_PREREQUISITES_VALID")
        # RFC 3986: a URI scheme has no case.
        for person in ("person:alice", "Person:alice", "PERSON:alice"):
            declared.software_requesters = (person,)
            with self.subTest(person=person), self.assertRaises(ValidationError):
                declared.evaluate()

    def test_eligible_person_shortens_but_never_extends_the_result(self):
        deployment = self.requested_by()
        result = deployment.evaluate()
        self.assertEqual((result.reason, result.supervision), ("NATIVE_PREREQUISITES_VALID", "stable"))
        self.assertEqual(result.human.reason, "HUMAN_ELIGIBLE")
        without = self.requested_by(self.OTHER_AGENT, installed=False)
        without.software_requesters = (self.OTHER_AGENT,)
        without = without.evaluate()
        self.assertEqual(result.expires_at, without.expires_at)
        self.assertEqual(result.tightened_constraints_bytes, without.tightened_constraints_bytes)
        deployment = self.requested_by()
        deployment.expire_delegation(1002)
        self.assertEqual(deployment.evaluate().expires_at, 1002)

    def test_ineligible_or_unproven_person_is_refused(self):
        def suspended(d): d.human_evidence["context"]["status"] = "suspended"
        def revoked(d): d.human_evidence["context"]["active_delegations"] = {}
        def another_request(d): d.human_evidence["request"]["request_id"] = "operation-2"
        def direct_human(d): d.human_evidence["context"]["actor_type"] = "human"
        def no_claims(d): d.human_claims = None
        for change, reason in ((suspended, "HUMAN_INELIGIBLE"), (revoked, "HUMAN_INELIGIBLE"),
                               (another_request, "HUMAN_INVALID"), (direct_human, "HUMAN_INVALID"),
                               (no_claims, "HUMAN_CLAIMS_REQUIRED")):
            with self.subTest(change=change.__name__):
                deployment = self.requested_by()
                change(deployment)
                result = deployment.evaluate()
                self.assertEqual((result.reason, result.supervision, result.expires_at), (reason, "silent_veto", None))

    def test_current_use_checks_the_person_again(self):
        import json
        import rfc8785
        from kinetic_trust_library.v3.demand_supplier import _digest
        from kinetic_trust_library.v3.existing_association import (
            AuthenticatedExistingAssociation, InstalledExistingAssociationVerifier)
        deployment = self.requested_by()
        accepted = deployment.evaluate()
        policy, association = deployment.policy, accepted.association
        bound, request = (json.loads(raw) for raw in (association.canonical_association_bytes, association.canonical_request_bytes))
        profile = dict(id="urn:fixture:current-use", version=1, zone="zone:alpha", formula="reserved-invocation-current-use-v1",
                       registry="registry:fixture", maximum_recheck_seconds=2)
        state = dict(profile_digest=_digest(profile, "sha256"), registry=profile["registry"], registry_epoch=1, state_revision=1,
                     replay_domain=request["replay_domain"], request_id=request["request_id"], request_digest=bound["request_digest"],
                     proof_digest=bound["proof_digest"], issuer="https://oracle.example.com", proof_jti=bound["proof_jti"],
                     reservation_anchor="audit:reservation", accepted_at=1000, checked_at=1000, expires_at=1002, status="active")

        class Source:
            def resolve(self, **kwargs):
                return AuthenticatedExistingAssociation(rfc8785.dumps(state), b"fixture-reservation")

        reserved = InstalledExistingAssociationVerifier(policy.association_verifier, rfc8785.dumps(profile), Source())
        def again(**claims):
            return policy.revalidate_existing(accepted, reservation_verifier=reserved, invocation_evidence=b"fixture-invocation",
                                              now=1000, clock_healthy=True, **claims)
        current = again()
        self.assertEqual((current.reason, current.human.reason), ("NATIVE_PREREQUISITES_VALID", "HUMAN_ELIGIBLE"))
        # A replaced delegation needs new claims. The accepted ones stay the default.
        deployment.expire_delegation(1001)
        self.assertEqual(again().reason, "HUMAN_INELIGIBLE")
        renewed = again(human_claims_bytes=deployment.human_claims)
        self.assertEqual((renewed.reason, renewed.expires_at), ("NATIVE_PREREQUISITES_VALID", 1001))
        deployment.human_evidence["context"]["status"] = "suspended"
        self.assertEqual(again().reason, "HUMAN_INELIGIBLE")

    def test_policy_must_match_the_evaluator(self):
        from dataclasses import replace
        deployment = self.requested_by()
        with self.assertRaisesRegex(ValidationError, "human eligibility policy differs"):
            deployment.evaluate(change_policy=lambda policy: replace(
                policy, human_verifier=replace(policy.human_verifier, receiving_zone="zone:other")))
        # One declaration can bind a Basic human profile beside a Standard readiness profile.
        with self.assertRaisesRegex(ValidationError, "human eligibility policy differs"):
            self.requested_by(human_level=1).evaluate()


if __name__ == "__main__":
    unittest.main()
