"""Who may open a Sponsorship Bond, and what keeps it open (KTP-IDENTITY 6 and 8.3, KTP-REPAIR 5.2)."""
from functools import partial
from importlib.util import find_spec
import json
from pathlib import Path
import unittest
from unittest import mock

from kinetic_trust_library.errors import ValidationError
from kinetic_trust_library.v3 import api
from kinetic_trust_library.v3.sponsorship_capital import project_bond_capital

INSTALLED = all(find_spec(n) for n in ("rfc8785", "jsonschema", "cryptography"))
GUARANTOR = "agent:guarantor:7gen:optimized:a1b2c3d4"
# Only the Guarantor stage, which starts at generation 7, can sponsor.
INELIGIBLE = ("agent:sponsored:acme:aria:0001", "agent:independent:6gen:acme:0001", "agent:guarantor:6gen:acme:0001",
              "agent:guarantor:acme:0001", "urn:not-an-agent", "guarantor", "person:", "person:a b", "PERSON:root")


class ViolatedBondTests(unittest.TestCase):
    """A bond closes when its duration expires without violations, or at intrinsic E_base 80."""

    def bond(self, **changes):
        return api.BondCapital(**{**dict(bond_id="bond:1", stake_amount=20, intrinsic_base=20, depth=1, opened_at=100,
                                         expires_at=200, violated=True), **changes})

    def test_expiry_does_not_release_the_stake_of_a_violated_bond(self):
        for now in (150, 200, 10**6):
            with self.subTest(now=now):
                held = project_bond_capital(self.bond(), now=now)
                self.assertEqual((held.phase, held.effective_reserve), ("active", 15))
        self.assertEqual(project_bond_capital(self.bond(violated=False), now=200).phase, "residual")

    def test_a_violated_bond_still_ends_in_every_other_way(self):
        for changes, phase, reserve in ((dict(intrinsic_base=80), "residual", 2), (dict(previously_closed=True), "residual", 2),
                                        (dict(for_cause_state="sustained"), "released", 0)):
            with self.subTest(**changes):
                ended = project_bond_capital(self.bond(**changes), now=300)
                self.assertEqual((ended.phase, ended.effective_reserve), (phase, reserve))

    def test_the_inventory_states_whether_a_violation_occurred(self):
        with self.assertRaises(TypeError):
            api.BondCapital("bond:1", 20, 0, 1, 100, 200)
        for unknown in (None, 0, "no"):
            with self.subTest(unknown=unknown), self.assertRaises(ValidationError):
                project_bond_capital(self.bond(violated=unknown), now=150)


@unittest.skipUnless(INSTALLED, "install v3-proofs")
class EligibleSponsorTests(unittest.TestCase):
    def setUp(self):
        from tests.unit.core.test_v3_sponsorship_repair import fixture
        self.policy, self.state, self.context, self.raw, self.body, _ = fixture()

    def assess(self, *, policy=True, now=1800000004, ial=3, held=()):
        import rfc8785
        from kinetic_trust_library.v3.demand_supplier import _digest
        body = self.body

        class Registry:
            def verify(self, *args, **kwargs):
                return api.AuthenticatedRootInstrument(rfc8785.dumps(body), (), issuer_zone="zone:alpha", sponsor_ial=ial,
                                                       sponsor_commitments=held)
        context = dict(self.context)
        if not policy:
            del context["sponsorship_repair_profile_digest"]
        self.state.update(body_digest=_digest(body, "sha256"), context_digest=_digest(context, "sha256"), bond_id=body["id"],
                          subject=body["subject"], checked_at=now, expires_at=now + 7)
        return api.InstalledRootVerifier(Registry(), "sha256", sponsorship_repair_verifier=self.policy if policy else None).evaluate(
            self.raw, context_bytes=rfc8785.dumps(context), evaluated_at=now)

    def test_only_a_person_or_a_guarantor_can_sponsor(self):
        self.assertGreater(self.assess().score, 0)
        for issuer in INELIGIBLE:
            with self.subTest(issuer=issuer):
                self.body["issuer"] = issuer
                refused = self.assess(policy=False)
                self.assertEqual((refused.score, json.loads(refused.projection_bytes)["reason"]), (0, "invalid_instrument"))
        self.body.update(issuer="person:acct:z1:0417", root_person="person:acct:z1:0417")
        self.assertGreater(self.assess().score, 0)

    def test_an_ended_bond_of_an_ineligible_sponsor_names_none(self):
        self.assertTrue(self.assess(now=self.body["end_time"]).bond_terms_verified)
        self.body["issuer"] = "agent:independent:6gen:acme:0001"
        self.assertFalse(self.assess(now=self.body["end_time"]).bond_terms_verified)

    def test_an_ended_bond_without_a_breach_check_names_no_sponsor(self):
        """KTP-REPAIR 5.2: a bond over the breach limit is void. Nobody checked this one."""
        self.assertFalse(self.assess(policy=False, now=self.body["end_time"]).bond_terms_verified)

    def test_breaches_are_counted_for_the_accountable_root(self):
        """KTP-REPAIR 5.2 bars "a root whose lineages carry" breaches, not the sponsoring agent."""
        for root in (self.body["root_person"], self.body["terminator"]["reference"]):
            with self.subTest(root=root):
                self.state["root"] = root
                self.assertEqual(self.assess().sponsorship_repair.root, root)
        for root in (GUARANTOR, "person:another", self.body["subject"], None):
            with self.subTest(root=root), self.assertRaises(ValidationError):
                self.state["root"] = root
                self.assess()

    def test_the_breach_rule_covers_a_bond_on_a_person(self):
        self.body.update(subject="person:newcomer", issuer="person:acct:z1:0417", root_person="person:acct:z1:0417")
        for name in ("generation", "lineage"):
            del self.context[name]
        self.context.update(subject="person:newcomer", subject_profile="person", receiving_zone="zone:alpha")
        self.state["root"] = "person:acct:z1:0417"
        self.assertGreater(self.assess().score, 0)
        self.state["counts"]["act-outside-decision"] = 2
        self.assertEqual(self.assess().score, 0)


@unittest.skipUnless(INSTALLED, "install v3-proofs")
class GenesisBondTests(unittest.TestCase):
    """A bond gives a genesis only on the terms on which it gives credit."""

    def verify(self, *, sponsor_ial=3, sponsor_commitments=(), **terms):
        import rfc8785
        from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat, load_der_public_key
        from kinetic_trust_library.v3 import _trajectory_reference as t
        from tests.unit.core._v3_genesis_bond import genesis_bond
        case = json.loads((Path(__file__).parents[3] / "spec/proposals/trajectory-signatures-v3.json").read_bytes())["cases"][0]
        birth, now, keys = case["record"], 1800000000, {}
        policy, bond, bond_context, selected = genesis_bond(birth, now=now, **terms)
        context = dict(case["trusted_context"], minimum_record_format=t.VERSION, sponsorship_repair_profile_digest=selected)
        for role in ("agent", "oracle"):
            binding = case[role + "_binding"]
            public = load_der_public_key(t.unb64(binding["public_key_spki_der_base64url"]))
            keys[binding["key_id"]] = dict(
                kid=binding["key_id"], subject=binding["subject"], zone_id=binding["zone_id"], purpose=binding["purpose"],
                alg=binding["algorithm"], kty="OKP", crv="Ed25519", x=t.b64(public.public_bytes(Encoding.Raw, PublicFormat.Raw)),
                revoked=False, not_before=1780000000, not_after=1840000000)
        state = dict(checked_at=now, context=context, head=t.head_binding(birth), predecessor=None, predecessor_context=None,
                     migration=None)

        class Registry:
            def resolve(self, **kwargs):
                return api.AuthenticatedTrajectoryContext(
                    rfc8785.dumps(state), rfc8785.dumps(keys), b"modeled head", api.AuthenticatedGenesisSponsorship(
                        birth["record_hash"], bond, bond_context, sponsor_ial=sponsor_ial, sponsor_commitments=sponsor_commitments))
        return api.InstalledTrajectoryVerifier(rfc8785.dumps(context), Registry(), sponsorship_repair_verifier=policy).verify(
            rfc8785.dumps(birth), now=now, clock_healthy=True).reason

    def test_an_eligible_sponsor_with_enough_standing_gives_a_genesis(self):
        self.assertEqual(self.verify(), "TRAJECTORY_VERIFIED")

    def test_an_ineligible_sponsor_gives_none(self):
        for issuer in INELIGIBLE:
            with self.subTest(issuer=issuer):
                self.assertEqual(self.verify(issuer=issuer), "TRAJECTORY_INVALID")

    def test_a_stake_that_the_sponsor_could_not_post_gives_none(self):
        held = api.BondCapital("bond:0", 75, 0, 1, 100, 4 * 10**9, violated=False)
        for change in (dict(sponsor_ial=1), dict(sponsor_ial=None), dict(sponsor_commitments=None), dict(sponsor_commitments=(held,)),
                       dict(inputs=dict(sponsor_e_base=90, stake_percentage=60)), dict(inputs={}), dict(inputs=None)):
            with self.subTest(**change):
                self.assertEqual(self.verify(**change), "TRAJECTORY_INVALID")


@unittest.skipUnless(INSTALLED, "install v3-proofs")
class BreachCheckedStandingTests(unittest.TestCase):
    """Standing accepts credit from a bond only after the breach rule was checked."""

    def test_software_standing_requires_the_breach_check(self):
        from tests.unit.core._v3_native_fixture import NativeDeployment
        installed = NativeDeployment(generation=2)
        installed.bond(GUARANTOR)
        self.assertEqual(installed.evaluate().reason, "NATIVE_PREREQUISITES_VALID")
        installed.breach_policy = False
        with self.assertRaisesRegex(ValidationError, "SPONSORSHIP_BREACH_POLICY_REQUIRED"):
            installed.core()

    def test_person_standing_requires_the_breach_check(self):
        from tests.unit.core import test_v3_tagged_person_standing as tagged
        bond, case = tagged.TaggedPersonStandingTests().bond, tagged.CASES["PS16"]
        bond(case["given"], case["expect"])
        with mock.patch.object(tagged, "assess", partial(tagged.assess, breaches_checked=False)), \
                self.assertRaisesRegex(ValidationError, "SPONSORSHIP_BREACH_POLICY_REQUIRED"):
            bond(case["given"], case["expect"])


if __name__ == "__main__":
    unittest.main()
