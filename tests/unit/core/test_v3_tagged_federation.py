"""KTP-FEDERATION §§1.4–7.4. Model signed terms, registry checks and delivery history.

Exercise Library admission and route planning, without claiming transmission,
receiver-side enforcement or persistence of a zone's independent evaluation.
"""
from dataclasses import replace
from decimal import Decimal
from fractions import Fraction
from hashlib import sha256
from importlib.util import find_spec
import json
from pathlib import Path
import unittest

from kinetic_trust_library.errors import ValidationError
from kinetic_trust_library.v3.demand_supplier import _digest
from kinetic_trust_library.v3.native_envelope import project_comparable_envelope, project_native_envelope
from kinetic_trust_library.v3.federation_records import plan_federation_delivery
from tests.unit.core.test_v3_federation import fixture
from tests.unit.core.test_v3_federation_records import destination
from tests.unit.core.test_v3_imported_standing import CEILINGS
from tests.unit.core.test_v3_person_federation import fixture as person_fixture


def local_envelope(act):
    return project_comparable_envelope(demand=act["A"], decision_capacity=act["E_trust"], capacity_known=True)


def admission(*, sender="zone-a", receiver="zone-b", ceiling=1, now=1000):
    import rfc8785
    verifier, state, operation, profile, _ = fixture(now=now)
    if (sender, receiver) != ("zone-a", "zone-b"):
        # Rename both parties, including the modeled registry and witness.
        for body in (state, profile):
            text = json.dumps(body).replace("zone-a", "__origin__").replace("zone-b", receiver)
            body.update(json.loads(text.replace("__origin__", sender)))
    profile["enforcement_classes"]["blue"]["factor_ceiling"] = ceiling
    state["profile_digest"] = _digest(profile, "sha256")
    verifier = replace(verifier, profile_bytes=rfc8785.dumps(profile))

    def evaluate():
        return verifier.evaluate(actual_operation=operation, evaluated_at=now, clock_healthy=True)
    return state, evaluate


def link(terms, kind="behavior"):
    sender, receiver = terms["parties"]
    state, evaluate = admission(sender=sender, receiver=receiver)
    agreement = state["agreement"]
    agreement["signed_by"] = terms["signedBy"]
    agreement["directions"][0]["factor"] = terms["factors"][f"{sender}-to-{receiver}"]
    agreement["data_handling"]["attestation_types"] = [kind]
    state["attestation"]["kind"] = kind
    return state["attestation"], evaluate


def sponsored(given, *, floor=50):
    """Supply the historical, current and home facts omitted by the scenarios."""
    import rfc8785
    from tests.unit.core.test_v3_federated_sponsorship import fixture as bond_fixture
    bond, terms = given["bond"], given["agreement"]
    verifier, state, body, instrument, context = bond_fixture(subject=bond.get("subject"),
        receiving_zone=bond["receivingZone"])
    profile = dict(json.loads(verifier.profile_bytes), sponsor_admission_floor=floor)
    verifier = replace(verifier, profile_bytes=rfc8785.dumps(profile))
    state["profile_digest"] = _digest(profile, "sha256")
    ctx = dict(json.loads(context), federated_sponsorship_profile_digest=state["profile_digest"])
    state["context_digest"] = _digest(ctx, "sha256")
    for part in (state["opening"], state["current"]):
        agreement = part["sponsor_admission"]["agreement"]
        agreement["directions"][0]["factor"] = terms["factors"]["zone-a-to-zone-b"]
        agreement["data_handling"]["cross_zone_sponsorship"] = terms["crossZoneSponsorship"]

    def evaluate():
        state["body_digest"] = _digest(body, "sha256")
        return verifier.evaluate(instrument, context_bytes=rfc8785.dumps(ctx),
                                 evaluated_at=state["checked_at"], clock_healthy=True)
    return state, body, evaluate


@unittest.skipUnless(find_spec("rfc8785") and find_spec("jsonschema"), "install v3-proofs")
class TaggedFederationTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        raw = (Path(__file__).parents[3] / "spec/proposals/federation-v1.json").read_bytes()
        if sha256(raw).hexdigest() != "17d8b4d30ae8ae350145663b769b3796f41ab0e79111e91bcb6926c9b8c01d77":
            raise AssertionError("federation-v1 differs from RFC v3.0.0")
        cls.cases = {c["id"][:4]: (c["given"], c["expect"])
                     for c in json.loads(raw, parse_float=str)["vectors"]}

    def test_fd01_fd03_void_authority_cannot_override_local_envelope(self):
        for case, effect in (("FD01", "delegate-veto"), ("FD03", "bind-foreign-act")):
            given, expected = self.cases[case]
            act = given["act"]
            state, evaluate = admission()
            clause_id = (given["agreement"]["clauses"][0]["id"] if case == "FD01"
                         else given["award"]["arbitrator"])
            state["agreement"]["clauses"] = [dict(id=clause_id, effect=effect)]
            result = evaluate()
            self.assertTrue(result.admitted)
            self.assertEqual(result.void_clauses, (clause_id,))
            self.assertEqual(result.receiving_zone, expected["decidedBy"])
            self.assertEqual(local_envelope(act).supervision == "silent_veto", expected["decision"] == "DENY")

    def test_fd02_foreign_proof_is_not_local_capacity(self):
        given, expected = self.cases["FD02"]
        act, foreign = given["act"], given["foreignProof"]
        self.assertEqual(act["zone"], given["receivingZone"])
        self.assertNotEqual(foreign["issuer"], act["zone"])
        self.assertGreater(foreign["e_trust"], act["A"])
        self.assertEqual(expected["decision"], "DENY")
        with self.assertRaisesRegex(ValidationError, "comparable capacity"):
            project_comparable_envelope(demand=act["A"], decision_capacity=given["localEvaluation"],
                                        capacity_known=False)
        for candidate in (given["foreignProof"], given["localEvaluation"]):
            with self.assertRaises(ValidationError):
                project_native_envelope(candidate)

    def test_fd04_fd05_local_evaluation_survives_severance_and_link_loss(self):
        given, expected = self.cases["FD04"]
        local, crossing = given["acts"]
        state, evaluate = admission(sender=crossing["zone"], receiver=crossing["target"])
        state["receiver_accepting"] = False
        result = evaluate()
        self.assertEqual(result.receiving_zone, given["severance"]["severingZone"])
        self.assertEqual(result.reason, "FEDERATION_ACCEPTANCE_ENDED")
        self.assertEqual([local_envelope(local).supervision != "silent_veto", result.admitted],
                         [decision == "PERMIT" for decision in expected["decisions"]])
        # There is no remote dependency on the independent local route.
        given, expected = self.cases["FD05"]
        self.assertEqual(local_envelope(given["act"]).supervision == "stable", expected["decision"] == "PERMIT")

    def test_fd06_fd08_fd09_only_signed_terms_weigh(self):
        for case in ("FD06", "FD08", "FD09"):
            given, expected = self.cases[case]
            state, evaluate = admission()
            terms = state["agreement"]
            direction = terms["directions"][0]
            if case == "FD06":
                signed, candidate = given["signedFactor"], given["decision"]
                direction.update(factor=candidate["newFactor"], signed_by=candidate["from"])
                self.assertFalse(evaluate().admitted)
                direction.update(factor=signed["value"], signed_by=signed["signedBy"])
            else:
                unsigned = given.get("sideLetter", given.get("amendment"))
                terms["signed_by"] = unsigned["signedBy"]
                if "directions" in unsigned:
                    direction["factor"] = unsigned["directions"]["zone-a-to-zone-b"]
                self.assertFalse(evaluate().admitted)
                terms["signed_by"] = given["agreement"]["signedBy"]
                direction["factor"] = given["agreement"]["directions"]["zone-a-to-zone-b"]
            self.assertEqual(evaluate().factor.applied_factor, Fraction(expected["appliedFactor"]))

    def test_fd07_changed_standing_has_a_new_evaluation_frame(self):
        # Published dispute routes, deadlines and handling are deployment facts.
        given, _ = self.cases["FD07"]
        change = given["decision"]
        state, evaluate = admission()
        frames = []
        for version, (key, when) in enumerate((("old", "before"), ("new", "after")), 1):
            state["agreement"]["version"] = version
            state["agreement"]["directions"][0].update(factor=change[key], signed_by=change["signedBy"])
            state.update(admission_id=f"ingress-{version}", ingress_at=900+version)
            result = evaluate()
            frames.append(result.frame_digest)
            self.assertEqual(result.derive_standing(ceilings=CEILINGS, root_available=True).base_trust,
                             given["subject"]["standingInZoneB"][when])
        self.assertNotEqual(*frames)

    def test_fd10_no_person_terms(self):
        given, expected = self.cases["FD10"]
        verifier, state, operation, _ = person_fixture()
        state["agreement"]["data_handling"]["persons"] = given["agreement"]["crosses"]["personStanding"]
        result = verifier.evaluate(actual_operation=operation, evaluated_at=1000, clock_healthy=True)
        self.assertEqual(result.admitted, expected["crossingAccepted"])
        self.assertIsNone(result.standing)

    def test_fd11_fd35_constraints_must_be_enforced_locally(self):
        given, expected = self.cases["FD11"]
        state, evaluate = admission()
        state["agreement"]["sovereignty_enforced"] = given["agreement"]["sovereigntyEnforced"]
        state["required_sovereignty"] = given["crossing"]["constraints"]
        self.assertEqual(evaluate().admitted, expected["crossingAccepted"])
        given, _ = self.cases["FD35"]
        label = given["data"]["constraintAttached"]
        state["required_sovereignty"] = [label]
        self.assertEqual(evaluate().reason, "FEDERATION_SOVEREIGNTY_UNAVAILABLE")
        state["agreement"]["sovereignty_enforced"][given["crossing"]["to"]].append(label)
        self.assertTrue(evaluate().admitted)

    def test_fd12_expired_agreement_ends_even_an_unexpired_attestation(self):
        from datetime import datetime
        given, _ = self.cases["FD12"]
        def timestamp(value):
            return int(datetime.fromisoformat(value.replace("Z", "+00:00")).timestamp())
        state, evaluate = admission(now=timestamp(given["now"]))
        expiry = timestamp(given["agreement"]["expires"])
        state["agreement"].update(starts_at=expiry-100, expires_at=expiry)
        state["ingress_at"] = expiry-1
        state["attestation"].update(attested_at=expiry-2, expires_at=timestamp(given["cachedForeignProof"]["exp"]))
        self.assertEqual(evaluate().reason, "FEDERATION_AGREEMENT_INACTIVE")

    def test_fd13_fd14_missing_accountability_or_receiver_signature(self):
        given, expected = self.cases["FD13"]
        state, evaluate = admission()
        state["agreement"]["parties"] = [dict(zone_id=p["zone"], terminator=p["terminator"],
            signing_authority=p["signingAuthority"]) for p in given["agreement"]["parties"]]
        self.assertEqual(evaluate().admitted, expected["agreementActive"])
        given, expected = self.cases["FD14"]
        state, evaluate = admission(receiver=given["crossing"]["to"])
        template = given["hubTemplate"]
        state["agreement"]["directions"][0].update(signed_by=template["signedBy"][0],
                                                  factor=template["directions"]["zone-a-to-spoke-2"])
        result = evaluate()
        self.assertEqual(result.factor.applied_factor, expected["appliedFactor"])
        self.assertFalse(result.admitted)

    def test_fd15_only_public_directions_and_factors(self):
        from kinetic_trust_library.v3.federation_terms import visible_federation_factors
        given, expected = self.cases["FD15"]
        state, _ = admission()
        agreement = state["agreement"]
        term = agreement["directions"][0]
        agreement["directions"] = [dict(term, from_zone=a, to_zone=b, signed_by=b, factor=value)
            for key, value in given["agreement"]["directions"].items() for a,b in [key.split("-to-")]]
        for reader in given["agreement"]["signedBy"]:
            visible = visible_federation_factors(agreement, reader_zone=reader)
            self.assertEqual(visible, {tuple(key.split("-to-")): dict(factor=Fraction(value),
                factors_by_action_class={}, factors_by_substrate_profile={})
                for key, value in expected["visible"]["directions"].items()})
        with self.assertRaises(ValidationError):
            visible_federation_factors(agreement, reader_zone="zone-c")
        agreement["directions"][0].update(signed_by="hub")
        self.assertNotIn(("zone-a", "zone-b"), visible_federation_factors(agreement, reader_zone="zone-b"))

    def test_fd16_offered_tiers_require_an_independent_adoption(self):
        from kinetic_trust_library.v3.recognition import project_coordination_history
        given, _ = self.cases["FD16"]
        offered = tuple(given["federationPolicy"]["offers"])
        result = project_coordination_history(zone=given["zone"], coordination="trust_tier_thresholds",
                                              offered_coordination=offered, acts=(), evaluated_at=1000)
        self.assertFalse(result.adopted)
        self.assertFalse(result.changes_agreement)

    def test_fd17_to_fd21_signed_factor_and_local_core(self):
        from kinetic_trust_library.v3.core_projection import project_native_core
        from kinetic_trust_library.v3.evidence_state import assess_required_factor
        from tests.unit.core.test_v3_native_core_projection import soul, FACTORS
        for case in ("FD17", "FD18", "FD19", "FD20", "FD21"):
            given, expected = self.cases[case]
            with self.subTest(case=case):
                cap = given.get("profile", {}).get("enforcementClassCeiling", {}).get("zone-b", 1)
                state, evaluate = admission(ceiling=cap)
                direction = state["agreement"]["directions"][0]
                direction["factor"] = given["agreement"]["factors"]["zone-a-to-zone-b"]
                base = given["crossing"]["attested"]["E_base"]
                state["attestation"].update(attested_base=base, exportable_base=base)
                if "receiverPolicy" in given:
                    policy = given["receiverPolicy"]
                    direction.update(floor=policy["floor"], lowering_policies=["liveness"])
                    state["lowered_factors"] = [dict(policy="liveness", factor=policy["behaviorModifier"])]
                result = evaluate()
                if case == "FD19":
                    self.assertEqual(result.admitted, expected["crossingAdmitted"])
                    self.assertEqual(result.factor.applied_factor, expected["appliedFactor"])
                    self.assertEqual(result.factor.clause_void, expected["clauseVoid"])
                    continue
                if "appliedFactor" in expected:
                    self.assertEqual(result.factor.applied_factor, Fraction(expected["appliedFactor"]))
                if "floorValid" in expected:
                    self.assertEqual(result.factor.floor_valid, expected["floorValid"])
                standing = result.derive_standing(ceilings=CEILINGS, root_available=True)
                if "localE_base" in expected:
                    self.assertEqual(standing.base_trust, expected["localE_base"])
                if "receiver" in given:
                    risk = given["receiver"]["R"]
                    factors = tuple(assess_required_factor(factor=f, required_signals=("local",),
                        populated_signals={"local":risk}, measured_stress=risk) for f in FACTORS)
                    core = project_native_core(soul("clear"), standing=standing, factors=factors,
                                               weights=dict.fromkeys(FACTORS, "0.2"), demand=40)
                    self.assertEqual(core.risk.measured_risk, Decimal(expected["localR"]))
                    self.assertEqual(core.capacity.measured_effective_trust, Decimal(expected["localE_trust"]))

    def test_fd22_new_factor_applies_at_next_ingress(self):
        given, expected = self.cases["FD22"]
        state, evaluate = admission()
        change = given["change"]
        subject = given["subjects"][0]
        state["ingress_at"] = 950
        state["agreement"]["directions"][0]["factor"] = change["from"]
        old = evaluate()
        state["agreement"].update(version=2, starts_at=955, signed_by=change["signedBy"])
        state["agreement"]["directions"][0]["factor"] = change["to"]
        self.assertEqual(evaluate().reason, "FEDERATION_AGREEMENT_INACTIVE")
        self.assertEqual(old.factor.applied_factor, Fraction(change["from"]))
        state.update(ingress_at=960, admission_id="next")
        self.assertEqual(evaluate().factor.applied_factor,
                         Fraction(expected[subject["id"]]["appliedFactorAtNextIngress"]))
        state["agreement"]["signed_by"] = []
        self.assertEqual(evaluate().admitted, expected["unsignedVariantBinds"])

    def test_structured_operands_cannot_become_signed_scalars(self):
        for field in ("factor", "exportable_base"):
            state, evaluate = admission()
            target = state["agreement"]["directions"][0] if field == "factor" else state["attestation"]
            target[field] = [0, [1], 0]
            with self.subTest(field=field):
                self.assertFalse(evaluate().admitted)

    def test_fd23_unrecorded_at_home_is_void(self):
        given, expected = self.cases["FD23"]
        bond = given["bond"]
        state, _, evaluate = sponsored(given)
        state["opening"]["home_recorded"] = bond["sponsorZone"] in bond["recordedIn"]
        result = evaluate()
        self.assertEqual(result.opening_valid, expected["bondValid"])
        self.assertEqual(result.active, expected["subjectAdmittedAsSponsored"])
        self.assertEqual(result.receiver_collateral, 0)

    def test_fd24_fd25_absolute_reserve_and_collateral(self):
        # Exact absolute-stake projections. 15/90 and 30/90 have no finite
        # decimal percentage representation in a signed root instrument.
        from kinetic_trust_library.v3.sponsorship_capital import BondCapital, project_sponsor_capital
        from kinetic_trust_library.v3.federated_sponsorship import receiver_collateral
        given, expected = self.cases["FD24"]
        sponsor = given["sponsor"]
        bonds = (BondCapital("prior", sponsor["existingBondsStake"], 0, 1, 800, 1200, violated=False),
                 BondCapital("new", given["bond"]["stake"], 0, 1, 900, 1100, violated=False))
        home = project_sponsor_capital(sponsor_base=sponsor["E_base"], bonds=bonds, now=900)
        self.assertFalse(home.overcommitted)
        self.assertEqual(home.available_base, expected["sponsorAvailableE_base"])
        given, expected = self.cases["FD25"]
        evidence, evaluate = link(given["agreement"])
        base = given["sponsor"]["attestedE_base"]
        evidence.update(attested_base=base, exportable_base=base)
        result = evaluate()
        self.assertEqual(result.derive_standing(ceilings=CEILINGS, root_available=True).base_trust,
                         expected["sponsorMeasureInB"])
        collateral = receiver_collateral(stake_amount=given["bond"]["stake"],
                                         opening_factor=result.factor, current_factor=result.factor)
        self.assertEqual(collateral, expected["collateralReceivedInB"])
        with self.assertRaises(ValidationError):
            receiver_collateral(stake_amount=given["bond"]["stake"], opening_factor=result.factor, current_factor=None)

    def test_fd26_inadmissible_sponsor(self):
        given, expected = self.cases["FD26"]
        state, body, evaluate = sponsored(given, floor=given["receiver"]["admissionFloorE_base"])
        base = given["sponsor"]["attestedE_base"]
        body["inputs"]["sponsor_e_base"] = base
        state["current"]["commitments"][-1]["stake_amount"] = base*body["inputs"]["stake_percentage"]//100
        for part in (state["opening"], state["current"]):
            part["home_base"] = base
            part["sponsor_admission"]["attestation"].update(attested_base=base, exportable_base=base)
        result = evaluate()
        self.assertEqual(result.sponsor_measure, expected["sponsorMeasureInB"])
        self.assertEqual(result.opening_valid, expected["bondValid"])
        self.assertFalse(result.active)

    def test_fd28_withdrawal_needs_no_home_penalty(self):
        given, expected = self.cases["FD28"]
        state, _, evaluate = sponsored(given)
        self.assertTrue(evaluate().active)
        # Independent receiver finding, without a home-zone adjudication.
        state["current"]["lent_withdrawn"] = given["event"]["breach"]
        result = evaluate()
        self.assertTrue(result.opening_valid)
        self.assertEqual(not result.active, expected["zone-b"]["lentStandingWithdrawn"])
        self.assertIsNone(result.root_sponsor_basis)

    def test_fd28_home_charges_the_sponsor_on_the_receivers_attestation(self):
        from kinetic_trust_library.v3 import api
        given, expected = self.cases["FD28"]
        # The case names no stake, severity or rate; these are modeled.
        finding = api.BondViolation(given["event"]["zoneBAttestation"], "MODERATE", 950, False)
        bond = api.BondCapital("bond:new", 18, 0, 1, 900, 1100, violated=given["event"]["breach"])
        # Nothing here asks whether the receiving zone withdrew its lent standing.
        home = api.project_sponsor_obligations(
            sponsor_base=90, obligations=(api.SponsorObligation(bond, 1, (finding,)),), now=960)
        self.assertEqual([item.cause for item in home.penalties], [expected["zone-a"]["on"]])
        self.assertEqual(home.base_after_penalty < 90, expected["zone-a"]["penaltyAssessed"])

    def test_fd29_severance_ends_lent_credit_only(self):
        given, expected = self.cases["FD29"]
        state, body, evaluate = sponsored(given)
        def instant(value):
            return state["opened_at"] + int(value.removeprefix("t+").removesuffix("d"))*86400
        for part in (state["opening"], state["current"]):
            admission = part["sponsor_admission"]
            admission["agreement"]["expires_at"] = instant(given["agreement"]["expires"])
            admission["attestation"]["expires_at"] = admission["agreement"]["expires_at"]
        body["end_time"] = instant(given["bond"]["duration"])
        current = state["current"]
        current["subject_intrinsic_base"] = given["subject"]["earnedInB"]
        current["commitments"][-1].update(expires_at=body["end_time"], intrinsic_base=current["subject_intrinsic_base"])
        current["severance_at"] = instant(given["severance"]["at"])
        self.assertTrue(evaluate().active)
        now = current["severance_at"]
        state.update(checked_at=now, expires_at=now+5)
        result = evaluate()
        self.assertEqual(result.ends_at, instant(expected["bondEndsAt"]))
        self.assertFalse(result.active)
        self.assertEqual(result.receiver_collateral, expected["standingInB"]["lent"])
        self.assertEqual(result.subject_intrinsic_base, expected["standingInB"]["earned"])

    def test_fd30_root_limit_and_breach_exposure(self):
        from kinetic_trust_library.v3.installed_repair import HARD_ENTRIES
        given, expected = self.cases["FD30"]
        state, body, evaluate = sponsored(given)
        state["root"] = body["root_person"] = given["sponsor"]["root"]
        zone, facts = next(iter(given["records"].items()))
        entries = {key:dict(hard=True, count_limit=1, declared_capacity=2, act_of="actor") for key in HARD_ENTRIES}
        entries["ordinary"] = dict(hard=False, count_limit=3, declared_capacity=3, act_of="actor")
        profile = dict(id="repair", version=1, aggregate_count_limit=facts["declaredCount"], entry_classes=entries)
        counts = dict.fromkeys(entries, 0)
        counts["ordinary"] = facts["unreconciledBreaches"]
        state["opening"]["repair_zones"] = [dict(zone_id=zone, root=state["root"], profile=profile,
            counts=counts, blocked_classes=[], aggregate_blocked=False, hard_blocked=False)]
        result = evaluate()
        self.assertEqual(result.opening_valid, expected["bondValid"])
        counts["ordinary"] = facts["declaredCount"]
        self.assertTrue(evaluate().opening_valid)
        exposure = plan_federation_delivery(kind="breach", subject_profile="software", breach_anchor="sponsor-breach",
            reconciliation_anchor=None, destinations=(destination(result.receiving_zone, bond_ever_opened=True),))
        self.assertEqual(exposure.disposition, expected["as"])
        self.assertEqual(exposure.required_destinations, tuple(expected["breachRecordsExportedTo"]))

    def test_fd31_witnessed_signatures(self):
        given, expect = self.cases["FD31"]
        record = given["attestation"]
        evidence, evaluate = link(given["agreement"], record["type"])
        evidence["signatures"] = [dict(zone_id=sig["zone"], registry_verified=sig["registryKeyMatch"],
            witnessed=sig["zone"] in record["actWitnessedBy"]) for sig in record["signatures"]]
        both = evaluate()
        self.assertEqual(both.admitted, expect["admitted"])
        evidence["signatures"][-1]["registry_verified"] = False
        self.assertFalse(evaluate().admitted)
        evidence["signatures"] = [s for s in evidence["signatures"] if s["witnessed"]]
        self.assertEqual([s["zone_id"] for s in evidence["signatures"]], expect["signaturesCounted"])
        self.assertEqual(evaluate().derive_standing(ceilings=CEILINGS, root_available=True),
                         both.derive_standing(ceilings=CEILINGS, root_available=True))

    def test_fd32_one_link(self):
        given, expect = self.cases["FD32"]
        for terms in given["agreements"].values():
            receiver = terms["parties"][1]
            evidence, evaluate = link(terms)
            result = evaluate()
            self.assertTrue(result.admitted)
            self.assertEqual(result.factor.applied_factor, Fraction(expect[receiver]["atFactor"]))
            if receiver == given["path"][-1]:
                evidence.update(link_count=len(given["path"])-1, earned_in_zone=given["attestation"]["issuedBy"])
                self.assertEqual(evaluate().admitted, expect[receiver]["admitsAttA"])

    def test_fd33_fd39_breach_exposure(self):
        for case in ("FD33", "FD39"):
            given, expect = self.cases[case]
            subject = given.get("subject")
            # FD33 leaves coverage implicit. FD39 supplies the actual reach.
            zones = [terms["parties"][1] for terms in given["agreements"].values()]
            plan = plan_federation_delivery(kind=given["record"]["type"], subject_profile="software",
                breach_anchor="breach", reconciliation_anchor=None, destinations=tuple(destination(zone,
                    standing_admitted=subject is None or zone in subject["standingAdmittedIn"],
                    bond_ever_opened=subject is not None and zone in subject["bondOpenedIn"],
                    attestation_admitted=subject is not None and zone in subject["attestationAdmittedIn"])
                for zone in zones))
            self.assertEqual(plan.required_destinations, tuple(expect["crossesTo"]))
            self.assertEqual(plan.permitted_destinations, plan.required_destinations)
            self.assertEqual(plan.disposition, expect["as"])
            self.assertEqual(plan.closes_receiver_exposure, expect["asReconciled"])

    def test_fd34_positive_evidence_never_sets_a_delta(self):
        given, expect = self.cases["FD34"]
        evidence, evaluate = link(given["agreement"], given["attestation"]["type"])
        result = evaluate()
        self.assertEqual(result.admitted, expect["admitted"])
        self.assertEqual(result.receiving_zone, expect["underPolicyOf"])
        evidence["deltaProposedBySender"] = given["attestation"]["deltaProposedBySender"]
        self.assertFalse(evaluate().admitted)

    def test_fd35_fd37_no_veto_or_delta_delivery(self):
        for case, kind, key in (("FD35", "soul-veto", "eventCrosses"), ("FD37", "delta", "admitted")):
            given, expect = self.cases[case]
            zone = given["crossing"]["to"] if case == "FD35" else given["message"]["to"]
            plan = plan_federation_delivery(kind=kind, subject_profile="software", breach_anchor="breach",
                reconciliation_anchor=None, destinations=(destination(zone, standing_admitted=True),))
            self.assertEqual(bool(plan.permitted_destinations), expect[key])

    def test_fd36_person_signed_acts_only(self):
        given, expect = self.cases["FD36"]
        verifier, state, operation, _ = person_fixture()
        outcomes = []
        for record in given["records"]:
            kind = "person-signed-acts" if record["kind"] == "attestation" else record["kind"]
            state["attestation"].update(kind=kind, signed_act=record.get("signedByPerson", False))
            outcomes.append(verifier.evaluate(actual_operation=operation, evaluated_at=1000, clock_healthy=True).admitted)
        self.assertEqual(outcomes, expect["crosses"])

    def test_fd38_only_locally_earned_standing_is_exportable(self):
        given, expect = self.cases["FD38"]
        evidence, evaluate = link(given["agreements"]["h-b"])
        subject = given["subject"]
        earned = subject["earnedAfterIngress"][given["crossing"]["from"]]
        evidence.update(attested_base=subject["ingress"][0]["admittedEBase"] + earned, exportable_base=earned)
        result = evaluate()
        self.assertEqual(result.exportable_base, expect["zone-h-attestedEBase"])
        self.assertEqual(result.derive_standing(ceilings=CEILINGS, root_available=True).base_trust,
                         expect["zone-b-admittedEBase"])
        evidence["earned_in_zone"] = subject["ingress"][0]["from"]
        self.assertEqual(evaluate().admitted, expect["zone-a-standingReachesB"])

    def test_fd40_notify_only_prior_recipients_with_two_anchors(self):
        given, expect = self.cases["FD40"]
        zones = [terms["parties"][1] for terms in given["agreements"].values()]
        for breach in given["breachRecords"]:
            repair = next(r for r in given["reconciliationRecords"] if r["closes"] == breach["anchor"])
            expected = expect[breach["subject"]]
            profile = "person" if breach["subject"].startswith("person-") else "software"
            plan = plan_federation_delivery(kind="reconciliation-anchored", subject_profile=profile,
                breach_anchor=breach["anchor"], reconciliation_anchor=repair["anchor"],
                destinations=tuple(destination(zone, breach_previously_delivered=zone in breach["crossedTo"])
                                   for zone in zones))
            self.assertEqual(plan.permitted_destinations, tuple(expected["crossesTo"]))
            self.assertEqual([v for _, v in plan.notification_payload], expected["recordCrosses"]["carries"])
            self.assertEqual(plan.closes_receiver_exposure, expected["receiverExposureClosedByIt"])

    def test_record_kinds_cannot_be_agreed_into_standing(self):
        given, _ = self.cases["FD37"]
        for kind in ("breach", "withdrawal-for-cause", "reconciliation-anchored", "reconciliation-record",
                     "silent-veto", "soul-veto", "reconciliation", "standing-delta", "delta", given["message"]["kind"]):
            with self.subTest(kind=kind):
                _, evaluate = link(given["agreement"], kind)
                result = evaluate()
                self.assertFalse(result.admitted)
                self.assertIsNone(result.exportable_base)
