"""Tagged person-standing semantics with modeled authenticated evidence sources."""

from dataclasses import replace
from fractions import Fraction
from hashlib import sha256
from importlib.util import find_spec
import json
from pathlib import Path
import unittest

from kinetic_trust_library.errors import ValidationError
from kinetic_trust_library.v3.assessed_root_selection import select_assessed_roots
from kinetic_trust_library.v3.base_trust import calculate_native_base_trust
from kinetic_trust_library.v3.demand_operation import digest_demand_operation
from kinetic_trust_library.v3.demand_supplier import _digest
from kinetic_trust_library.v3.installed_root import AuthenticatedRootInstrument, InstalledRootVerifier
from kinetic_trust_library.v3.person_action import assess_person_tier_and_capacity
from kinetic_trust_library.v3.person_standing import calculate_imported_person_standing, calculate_person_standing
from kinetic_trust_library.v3.sponsorship_capital import BondCapital, project_sponsor_capital
from tests.unit.core._v3_breach_policy import breach_policy
from tests.unit.core._v3_sponsor_obligations import obligations_policy
from kinetic_trust_library.v3.trust_tier import classify_trust_tier
from tests.unit.core.test_v3_installed_person_standing import fixture
from tests.unit.core.test_v3_person_federation import fixture as federation_fixture

SPEC = Path(__file__).parents[3] / "spec/proposals"
RAW = (SPEC / "person-standing-v1.json").read_bytes()
VECTORS = json.loads(RAW)["vectors"]
CASES = {case["id"][:4]: case for case in VECTORS}
PRODUCT = {
    "PS04": "Prevent use of a zone measure for employment reviews or ranking.",
    "PS11": "Deliver explanation and contest access independently of standing.",
}


def instrument(name):
    return json.loads((SPEC / "external-root-v1.json").read_bytes())["instruments"][name]["body"]


def assess(body, context, now, *, standing=None, sponsor_ial=None, breaches_checked=True):
    """Model the adapter's authenticated snapshot, including facts outside the wire body.

    The vectors state no breach inventory for a bond's root. Model an empty one.
    """
    import rfc8785

    policy = None
    if body["kind"] == "sponsorship_bond" and breaches_checked:
        deployment = json.loads(fixture()["v"].deployment_profile_bytes)
        policy, context["sponsorship_repair_profile_digest"] = breach_policy(
            body, deployment=deployment, zone=context["receiving_zone"])
        context["deployment_digest"] = _digest(deployment, "sha256")

    class Source:
        def verify(self, evidence, *, context_bytes, evaluated_at):
            facts = None
            if standing is not None:
                facts = rfc8785.dumps(dict(
                    instrument_digest="sha256:" + sha256(evidence).hexdigest(),
                    context_digest=_digest(json.loads(context_bytes), "sha256"),
                    subject=body["subject"], terminator=body["terminator"], standing=standing,
                    anchor="audit:institution", as_of=evaluated_at, expires_at=body["end_time"],
                ))
            return AuthenticatedRootInstrument(evidence, (), issuer_zone=context["receiving_zone"], sponsor_commitments=(),
                                               person_standing_bytes=facts, sponsor_ial=sponsor_ial)

    return InstalledRootVerifier(Source(), "sha256", sponsorship_repair_verifier=policy).evaluate(
        rfc8785.dumps(body), context_bytes=rfc8785.dumps(context), evaluated_at=now)


def evaluate(f):
    return f["v"].evaluate(roots=f["roots"], actual_operation=f["op"], evaluated_at=f["now"],
                           clock_healthy=True).standing


def person(g, *, risk=0):
    """Supply PS01's ledger sample where the vector gives only a contribution and count."""
    import rfc8785

    sample = CASES["PS01"]["given"]
    f = fixture()
    subject, zone = g["subject"], g.get("zone", sample["zone"])
    f["op"]["actor"] = subject
    f["profile"]["zone"] = zone
    f["v"] = replace(f["v"], profile_bytes=rfc8785.dumps(f["profile"]),
                     sponsor_obligations_verifier=obligations_policy((), deployment=f["dp"], zone=zone))
    context = dict(json.loads(f["roots"].context_bytes), subject=subject, receiving_zone=zone)
    candidates = []
    for i, item in enumerate(g.get("root_instruments", [g])):
        body = instrument("person-attestation")
        body.update(subject=subject, root_person=subject, id=f"root:{i}", issuer=f"urn:issuer:{i}")
        # Put exposure in reverse order so software ranking cannot pass PS13.
        body["inputs"].update(declared_exposure=100 - 99*i, anchored_capacity=100)
        term = item["terminator"]
        body["terminator"] = dict(kind=term["kind"], reference=term["id"])
        candidates.append(assess(body, context, f["now"], standing=term["standing"]))
    f["roots"] = select_assessed_roots(tuple(candidates), context_bytes=rfc8785.dumps(context),
                                       evaluated_at=f["now"], algorithm="sha256")
    # Supply the independently expected institution from the ledger source.
    strongest = max(g.get("root_instruments", [g]), key=lambda x: x["terminator"]["standing"])
    term = strongest["terminator"]
    signed = [dict(act, subject=subject, zone=zone, id=f"act:{i}", anchor=f"sig:{i}", occurred_at=100+i)
              for i, act in enumerate(g.get("signed_acts", sample["signed_acts"]))]
    f["state"].update(subject=subject, zone=zone, signed_acts=signed, zone_risk=risk,
                      profile_digest=_digest(f["profile"], "sha256"),
                      operation_digest=digest_demand_operation(f["op"], algorithm="sha256"),
                      root_digest=json.loads(f["roots"].selected.projection_bytes)["attestation_digest"],
                      por_contribution=g["PoR_contribution"], trajectory_length=g["trajectory_length"],
                      ceilings={c["ceiling"]: c["value"] for c in g["applicable_ceilings"]})
    f["state"]["terminator"].update(identity=dict(kind=term["kind"], reference=term["id"]),
                                    standing=term["standing"])
    return f


@unittest.skipUnless(find_spec("rfc8785") and find_spec("jsonschema"), "install v3-proofs")
class TaggedPersonStandingTests(unittest.TestCase):
    def test_tagged_contract(self):
        self.assertEqual(sha256(RAW).hexdigest(), "46cbcb51ef38a03b8cf0ef72690cb133ca9a2705955064560577f7ce46a1831d")
        self.assertEqual([v["id"][:4] for v in VECTORS], [f"PS{i:02}" for i in range(1, 19)])
        for key, case in CASES.items():
            if key in PRODUCT:
                continue
            with self.subTest(case=case["id"]):
                g, e = case["given"], case["expect"]
                if key in ("PS01", "PS13", "PS18"):
                    self.composition(g, e)
                elif key in ("PS02", "PS09", "PS10"):
                    self.ledger(g, e)
                elif key == "PS03":
                    self.lapsed(g, e)
                elif key in ("PS05", "PS06", "PS07", "PS08"):
                    self.transfer(g, e)
                elif key in ("PS12", "PS14", "PS17"):
                    self.actions(g, e)
                else:
                    self.bond(g, e)

    def composition(self, g, e):
        bases = []
        for variant in g.get("cases", [{}]):
            f = person({**g, **variant})
            result = evaluate(f)
            self.assertEqual(result.raw_base, e["E_raw"])
            self.assertNotIn("generation", dict(result.ceilings))
            self.assertFalse(result.action_permitted)
            if "Root_score" in e:
                self.assertEqual(f["roots"].selected.score, e["Root_score"])
                self.assertEqual(result.root_term, e["root_term"])
            self.assertEqual(len(result.signed_act_anchors), len(f["state"]["signed_acts"]))
            bases.append(result.base_trust)
        self.assertEqual(bases if "cases" in g else bases[0], e["E_base"])

    def ledger(self, g, e):
        f = person(CASES["PS01"]["given"])
        before = evaluate(f)
        state = f["state"]
        if "incident" in g:
            self.assertEqual(g["incident"]["acts_signed_by_subject"], [])
            state["incident"] = g["incident"]
            with self.assertRaises(ValidationError):
                evaluate(f)
            del state["incident"]
            self.assertEqual(evaluate(f).por_contribution, e["PoR_contribution"])
            state["signed_acts"] = []
            with self.assertRaises(ValidationError):
                evaluate(f)
            return
        for offered in g["offered_inputs"]:
            name = offered["name"]
            self.assertIn(name, e["rejected"])
            state[name] = offered.get("value", offered.get("source"))
            with self.assertRaises(ValidationError):
                evaluate(f)
            del state[name]
        self.assertEqual(evaluate(f), before)
        self.assertEqual(before.base_trust, CASES["PS01"]["expect"]["E_base"])
        self.assertNotIn("generation", dict(before.ceilings))

    def lapsed(self, g, e):
        body = dict(instrument("attestation"), subject=g["subject"], **g["root_instrument"])
        ctx = dict(subject=g["subject"], subject_profile="software", generation=3, lineage="independent",
                   receiving_zone="zone:blue", hop_bound=4)
        root = assess(body, ctx, 1800000004)
        # external-root.md §1 maps the lifecycle's undeclared reason to wire missing.
        self.assertEqual(json.loads(root.projection_bytes), dict(kind="none", status="none", reason="missing"))
        self.assertEqual(root.score, e["Root_score"])
        # PS03 states the upper bound before tighter generation/other ceilings.
        base = calculate_native_base_trust(por_contribution=g["PoR_contribution"], root_score=root.score,
            peer_share=g["peer_share"], peer_score=0, ceilings=dict(generation=55, ial=95, trajectory=100, adversity=100))
        self.assertEqual(base.raw_base, e["E_raw"])
        cap = dict(base.ceilings)["external_root_missing"]
        self.assertEqual(cap, e["E_base_max"])
        self.assertEqual(classify_trust_tier(cap), e["tier_at_R_zero"])
        self.assertEqual(base.base_trust, 55)

    def transfer(self, g, e):
        import rfc8785

        verifier, state, op, profile = federation_fixture()
        a = g["agreement"]
        self.assertEqual(op["actor"], g["subject"])
        state["attestation"].update(exportable_base=g["E_base_external"], attested_base=g["E_base_external"])
        if a["exists"]:
            profile["enforcement_classes"]["blue"]["factor_ceiling"] = 1
            profile["zone_ceiling"] = a["zone_mass_ceiling"]
            state["profile_digest"] = _digest(profile, "sha256")
            verifier = replace(verifier, profile_bytes=rfc8785.dumps(profile))
            state["agreement"]["directions"][0]["factor"] = a["person_trust_factor"]
        else:
            state["agreement"] = None
        result = verifier.evaluate(actual_operation=op, evaluated_at=1000, clock_healthy=True)
        self.assertEqual(result.admitted, e["transferred"])
        self.assertFalse(result.action_permitted)
        if not result.admitted:
            self.assertIsNone(result.standing)
            projection = calculate_imported_person_standing(
                subject=g["subject"], source_zone=CASES["PS05"]["given"]["from_zone"], receiving_zone=g["to_zone"],
                exportable_base=g["E_base_external"], agreement_exists=a["exists"], receiver_signed=False,
                person_factor=None, zone_ceiling=profile["zone_ceiling"])
            self.assertFalse(projection.transferred)
            self.assertEqual(projection.base_trust, e["E_base_zone"])
            return
        self.assertEqual(result.standing.base_trust, e["E_base_zone"])
        if "E_base_zone_before_ceiling" in e:
            self.assertEqual(result.standing.raw_base, e["E_base_zone_before_ceiling"])
        if e.get("composesFromSignedActsInReceivingZone"):
            local = dict(id="act:local", anchor="sig:local", kind="approval", subject=g["subject"],
                         zone=result.standing.receiving_zone, occurred_at=1000, under_stress=True)
            def compose(act):
                return calculate_person_standing(subject=g["subject"], zone=result.standing.receiving_zone,
                    signed_acts=(act,), por_contribution=1, terminator_standing=0, ceilings={"trajectory_length":50},
                    trajectory_length=1, zone_risk=0, evaluated_at=1001)
            self.assertEqual(compose(local).base_trust, 1)
            with self.assertRaises(ValidationError):
                compose(dict(local, zone=result.standing.source_zone))

    def actions(self, g, e):
        if "zone_R" in g:
            standing = evaluate(person(CASES["PS01"]["given"], risk=g["zone_R"]))
            self.assertEqual(standing.base_trust, g["E_base"])
            trust = standing.effective_trust
            self.assertEqual(trust, e["E_trust"])
        else:
            trust = g["E_trust"]
        for act, decision in zip(g["candidate_actions"] if "candidate_actions" in g else [g["act"]],
                                 e.get("decisions", [e]), strict=True):
            result = assess_person_tier_and_capacity(effective_trust=trust, operational_e=g["operational_E"],
                action_risk=act["A"], action_class=act.get("class"), ledger_act=act.get("kind"))
            self.assertEqual(result.tier, e.get("tier", g.get("tier")))
            self.assertEqual(result.tier_checked, decision.get("tierChecked", True))
            self.assertEqual(result.capacity_e, decision["E"])
            self.assertEqual(result.capacity_passed, decision["capacityPassed"])
            self.assertEqual(result.silent_veto, decision["silent_veto"])
            self.assertEqual(result.veto_reason, decision.get("vetoReason"))

    def bond(self, g, e):
        import rfc8785
        from kinetic_trust_library.v3.sponsorship_capital import calculate_person_stake

        f = fixture()
        newcomer = "root_instruments" in g
        offer = g["root_instruments"][0] if newcomer else g
        sponsor = offer["sponsor"]
        # PS15 omits proofing level. Model the minimum eligible IAL for this amount.
        ial = sponsor.get("ial", 2)
        body = instrument("person-bond" if newcomer else "bond")
        body.update(issuer=sponsor["id"], root_person=sponsor["id"])
        body["inputs"] = dict(sponsor_e_base=sponsor["E_base"], stake_percentage=offer["stake_percentage"])
        ctx = dict(json.loads(f["roots"].context_bytes), subject=body["subject"])
        if newcomer:
            self.assertEqual(body["subject"], g["subject"])
            term = sponsor["terminator"]
            body["terminator"] = dict(kind=term["kind"], reference=term["id"])
        else:
            ctx.update(subject_profile="software", lineage=g["sponsored"]["stage"], generation=0)
        root = assess(body, ctx, f["now"], sponsor_ial=ial)
        projection = json.loads(root.projection_bytes)
        self.assertEqual(projection["sponsor_id"], sponsor["id"])
        self.assertEqual(root.score, e.get("sponsored", e)["Root_score"])
        if not newcomer:
            stake = calculate_person_stake(sponsor_base=sponsor["E_base"], sponsor_ial=ial,
                                           stake_percentage=offer["stake_percentage"])
            self.assertEqual(stake, e["stake_amount"])
            bond = BondCapital(body["id"], stake, g["sponsored"]["intrinsic_E_base"], 1,
                               body["start_time"], body["end_time"], violated=False)
            capital = project_sponsor_capital(sponsor_base=sponsor["E_base"], bonds=(bond,), now=f["now"])
            self.assertEqual(capital.available_base, e["sponsor_available_E_base"])
            base = calculate_native_base_trust(por_contribution=0, root_score=root.score, peer_share=0,
                peer_score=0, ceilings=dict(generation=25, ial=80, trajectory=50, adversity=60))
            self.assertEqual(base.raw_base, Fraction(str(e["sponsored"]["root_term"])))
            return

        self.assertEqual(projection["terminator"]["reference"], e["chainTerminatesAt"])
        f["op"]["actor"] = g["subject"]
        f["state"].update(subject=g["subject"], operation_digest=digest_demand_operation(f["op"], algorithm="sha256"),
                          signed_acts=g["signed_acts"], trajectory_length=g["trajectory_length"],
                          por_contribution=0, zone_risk=g["zone_R"], terminator=g["terminator"],
                          ceilings={c["ceiling"]: c["value"] for c in g["applicable_ceilings"]},
                          root_digest=projection["bond_digest"])
        f["roots"] = select_assessed_roots((root,), context_bytes=rfc8785.dumps(ctx),
                                           evaluated_at=f["now"], algorithm="sha256")
        live = evaluate(f)
        self.assertEqual((live.root_term, live.raw_base, live.base_trust, live.effective_trust),
                         (e["root_term"], e["E_raw"], e["E_base"], e["E_trust"]))
        self.assertEqual(classify_trust_tier(live.effective_trust), e["tier"])
        self.assertNotIn("generation", dict(live.ceilings))
        f["now"] = body["end_time"]
        closed = assess(body, ctx, f["now"], sponsor_ial=ial)
        self.assertEqual(json.loads(closed.projection_bytes)["kind"], e["afterClosure"]["root_instrument"])
        f["roots"] = select_assessed_roots((closed,), context_bytes=rfc8785.dumps(ctx),
                                           evaluated_at=f["now"], algorithm="sha256")
        f["state"].update(checked_at=f["now"], expires_at=f["now"]+1, root_digest=None)
        self.assertIsNone(f["roots"].selected)
        self.assertEqual(evaluate(f).root_term, e["afterClosure"]["root_term"])

    def test_undeclared_chain_is_distinct_from_malformed_or_overlong_chain(self):
        body = instrument("attestation")
        ctx = dict(subject=body["subject"], subject_profile="software", generation=7, lineage="guarantor",
                   receiving_zone="zone:blue", hop_bound=4)
        for field in ("chain_length", "terminator"):
            with self.subTest(missing=field):
                incomplete = body.copy()
                del incomplete[field]
                root = assess(incomplete, ctx, 1800000004)
                self.assertEqual(json.loads(root.projection_bytes)["reason"], "missing")
                self.assertEqual(root.score, 0)
        for length, reason in ((True, "invalid_instrument"), (0, "invalid_instrument"), (5, "over_hop_bound")):
            with self.subTest(length=length):
                root = assess(dict(body, chain_length=length), ctx, 1800000004)
                self.assertEqual(json.loads(root.projection_bytes)["reason"], reason)
                self.assertEqual(root.score, 0)

    def test_person_bond_needs_authenticated_sufficient_proofing_and_another_person(self):
        body = instrument("person-bond")
        ctx = dict(subject=body["subject"], subject_profile="person", receiving_zone="zone:blue", hop_bound=4)
        for ial in (None, True, 1, 2, 4):
            with self.subTest(ial=ial):
                self.assertEqual(assess(body, ctx, 1800000004, sponsor_ial=ial).score, 0)
        body["inputs"]["stake_percentage"] = 25
        self.assertEqual(assess(body, ctx, 1800000004, sponsor_ial=2).score, 40)
        body["issuer"] = body["root_person"] = body["subject"]
        self.assertEqual(assess(body, ctx, 1800000004, sponsor_ial=3).score, 0)
