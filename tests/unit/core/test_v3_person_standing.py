"""Person standing is zone-scoped evidence, never human capacity or rank."""
import unittest
import json
import hashlib
from pathlib import Path
from decimal import Decimal
from kinetic_trust_library.errors import ValidationError


def acts():
    return tuple(dict(id="act:"+str(i),subject="person:acct:z1:0417",zone="zone:blue",
        kind=kind,under_stress=kind in ("approval","veto_clear"),anchor="signature:"+str(i),occurred_at=100+i)
        for i,kind in enumerate(("bond_posted","attestation_issued","approval","veto_clear","decision_contested")))


class PersonStandingTests(unittest.TestCase):
    def test_exact_published_source_and_composition_cases(self):
        raw=(Path(__file__).parents[3]/"spec/proposals/person-standing-v1.json").read_bytes()
        self.assertEqual(hashlib.sha256(raw).hexdigest(),"46cbcb51ef38a03b8cf0ef72690cb133ca9a2705955064560577f7ce46a1831d")
        cases={c["id"]:c for c in json.loads(raw)["vectors"]}
        source=cases["PS01-signed-acts-compose"]
        given=source["given"];expected=source["expect"]
        r=self.compose(por_contribution=given["PoR_contribution"],terminator_standing=given["terminator"]["standing"],
            ceilings={c["ceiling"]:c["value"] for c in given["applicable_ceilings"]},
            trajectory_length=given["trajectory_length"])
        self.assertEqual(r.base_trust,expected["E_base"]);self.assertEqual(r.raw_base,expected["E_raw"])
        self.assertEqual(r.root_term,expected["root_term"])
        for name in ("PS05-transfer-by-agreement","PS06-agreement-admits-at-zero","PS07-no-agreement-no-transfer","PS08-ceiling-binds"):
            from kinetic_trust_library.v3.person_standing import calculate_imported_person_standing
            g=cases[name]["given"];a=g["agreement"];e=cases[name]["expect"]
            r=calculate_imported_person_standing(subject=g["subject"],source_zone=g.get("from_zone","zone-blue-z1"),
                receiving_zone=g["to_zone"],exportable_base=g["E_base_external"],agreement_exists=a["exists"],
                receiver_signed=a["exists"],person_factor=a.get("person_trust_factor"),zone_ceiling=a.get("zone_mass_ceiling",100))
            self.assertEqual(r.transferred,e["transferred"]);self.assertEqual(r.base_trust,e["E_base_zone"])

    def compose(self,**kw):
        from kinetic_trust_library.v3.person_standing import calculate_person_standing
        args=dict(subject="person:acct:z1:0417",zone="zone:blue",signed_acts=acts(),por_contribution=42,
            terminator_standing=80,ceilings={"ial":95},zone_risk=Decimal("0.25"),evaluated_at=200)
        return calculate_person_standing(**dict(args,**kw))

    def test_published_ps01_and_ps12_allocation(self):
        r=self.compose()
        self.assertEqual(r.root_term,24);self.assertEqual(r.raw_base,66)
        self.assertEqual(r.base_trust,66);self.assertEqual(r.effective_trust,Decimal("49.5"))
        self.assertFalse(r.action_permitted)
        self.assertEqual(r.subject,"person:acct:z1:0417");self.assertEqual(r.zone,"zone:blue")

    def test_no_software_defaults_or_observed_behavior_inputs(self):
        for field in ("generation","lineage","mass_ceiling","mitosis","behavioral_risk_score"):
            with self.subTest(field=field),self.assertRaises(ValidationError):
                self.compose(ceilings={field:50})
        a=list(acts());a[0]=dict(a[0],kind="login_timing_profile")
        with self.assertRaises(ValidationError):self.compose(signed_acts=tuple(a))

    def test_resilience_needs_actual_signed_stress_acts(self):
        quiet=tuple(dict(a,under_stress=False) for a in acts())
        with self.assertRaises(ValidationError):self.compose(signed_acts=quiet)
        self.assertEqual(self.compose(signed_acts=quiet,por_contribution=0).base_trust,24)

    def test_subject_zone_anchor_and_time_bindings(self):
        for patch in (dict(subject="person:other"),dict(zone="zone:other"),dict(anchor=""),dict(occurred_at=201),dict(under_stress=1)):
            a=list(acts());a[0]=dict(a[0],**patch)
            with self.subTest(patch=patch),self.assertRaises(ValidationError):self.compose(signed_acts=tuple(a))
        with self.assertRaises(ValidationError):self.compose(signed_acts=acts()+acts()[:1])
        with self.assertRaises(ValidationError):self.compose(subject="agent:3gen:a")

    def test_declared_ceilings_only_and_no_root_credit(self):
        self.assertEqual(self.compose(ceilings={"ial":40}).base_trust,40)
        self.assertEqual(self.compose(terminator_standing=0,por_contribution=70,ceilings={}).base_trust,70)
        with self.assertRaises(ValidationError):self.compose(por_contribution=71)

    def test_person_trajectory_ceiling_counts_authenticated_signed_acts(self):
        cases={c["id"]:c for c in json.loads((Path(__file__).parents[3]/"spec/proposals/person-standing-v1.json").read_bytes())["vectors"]}
        case=cases["PS18-trajectory-ceiling-counts-signed-acts"]
        for given, expected in zip(case["given"]["cases"], case["expect"]["E_base"], strict=True):
            with self.subTest(count=given["trajectory_length"]):
                result=self.compose(por_contribution=40,ceilings={"trajectory_length":given["applicable_ceilings"][0]["value"]},
                    trajectory_length=given["trajectory_length"])
                self.assertEqual(result.raw_base,case["expect"]["E_raw"])
                self.assertEqual(result.base_trust,expected)
        with self.assertRaises(ValidationError):
            self.compose(ceilings={"trajectory_length":70},trajectory_length=999)

    def test_zero_operational_trust_is_a_veto_even_for_a_zero_risk_act(self):
        from kinetic_trust_library.v3.person_action import assess_person_tier_and_capacity
        for act in (dict(action_class="Heartbeat"), dict(ledger_act="approval")):
            with self.subTest(**act):
                result = assess_person_tier_and_capacity(effective_trust=90, operational_e=0, action_risk=0, **act)
                self.assertEqual((result.capacity_passed, result.silent_veto, result.veto_reason),
                                 (False, True, "TRUST_INSUFFICIENT"))
                self.assertFalse(assess_person_tier_and_capacity(
                    effective_trust=90, operational_e=1, action_risk=0, **act).silent_veto)

    def test_a_contest_never_depends_on_standing(self):
        """KTP-CORE 5.1.1: standing is never a prerequisite for explanation, correction or review."""
        from kinetic_trust_library.v3.person_action import assess_person_tier_and_capacity
        for operational, risk in ((0, 0), (0, 40), (10, 40)):
            with self.subTest(operational=operational, risk=risk):
                facts = dict(effective_trust=0, operational_e=operational, action_risk=risk)
                contest = assess_person_tier_and_capacity(ledger_act="decision_contested", **facts)
                self.assertEqual((contest.capacity_checked, contest.silent_veto, contest.veto_reason), (False, False, None))
                approval = assess_person_tier_and_capacity(ledger_act="approval", **facts)
                self.assertEqual((approval.capacity_checked, approval.veto_reason), (True, "TRUST_INSUFFICIENT"))

    def test_a_contest_needs_no_measurement_and_reports_none(self):
        from kinetic_trust_library.v3.person_action import assess_person_tier_and_capacity
        for facts in (dict(effective_trust=None, operational_e=None, action_risk=None),
                      dict(effective_trust=60, operational_e=50, action_risk=10, zone_risk="0.5"),
                      dict(effective_trust=-1, operational_e="unreadable", action_risk=1000)):
            with self.subTest(facts=facts):
                contest = assess_person_tier_and_capacity(ledger_act="decision_contested", **facts)
                self.assertEqual((contest.tier, contest.tier_checked, contest.capacity_e, contest.capacity_checked, contest.capacity_passed),
                                 (None, False, None, False, None))
                self.assertEqual((contest.silent_veto, contest.veto_reason), (False, None))
        for name in ("effective_trust", "operational_e", "action_risk"):
            facts = dict(dict(effective_trust=60, operational_e=50, action_risk=10), **{name: None})
            for act in (dict(ledger_act="approval"), dict(action_class="Heartbeat")):
                with self.subTest(unknown=name, act=act), self.assertRaises(ValidationError):
                    assess_person_tier_and_capacity(**facts, **act)

    def test_lost_capacity_is_reported_before_the_tier(self):
        """KTP-CORE 6.7 checks capacity first."""
        from kinetic_trust_library.v3.person_action import assess_person_tier_and_capacity
        for operational, risk in ((0, 0), (10, 40)):
            both = assess_person_tier_and_capacity(effective_trust=0, operational_e=operational, action_risk=risk, action_class="Write (logs)")
            self.assertEqual((both.capacity_passed, both.veto_reason), (False, "TRUST_INSUFFICIENT"))
        tier = assess_person_tier_and_capacity(effective_trust=0, operational_e=50, action_risk=10, action_class="Write (logs)")
        self.assertEqual((tier.capacity_passed, tier.veto_reason), (True, "TIER_RESTRICTION"))

    def test_every_signed_act_kind_can_be_checked(self):
        from kinetic_trust_library.v3.person_action import assess_person_tier_and_capacity
        from kinetic_trust_library.v3.person_standing import ACT_KINDS
        self.assertIn("decision_contested", ACT_KINDS)
        for kind in ACT_KINDS:
            with self.subTest(kind=kind):
                self.assertFalse(assess_person_tier_and_capacity(
                    effective_trust=60, operational_e=50, action_risk=10, ledger_act=kind).silent_veto)
        with self.assertRaises(ValidationError):
            assess_person_tier_and_capacity(effective_trust=60, operational_e=50, action_risk=10, ledger_act="other")

    def test_person_action_vectors_keep_tier_and_adapter_capacity_separate(self):
        from kinetic_trust_library.v3.person_action import assess_person_tier_and_capacity
        cases={c["id"]:c for c in json.loads((Path(__file__).parents[3]/"spec/proposals/person-standing-v1.json").read_bytes())["vectors"]}
        for name in ("PS12-trust-score-sets-the-tier","PS14-capacity-from-the-adapter"):
            case=cases[name];given=case["given"]
            trust=(Decimal(str(given["E_base"]))*(1-Decimal(str(given["zone_R"])))
                   if "E_base" in given else given["E_trust"])
            for action,expected in zip(given["candidate_actions"],case["expect"]["decisions"],strict=True):
                with self.subTest(case=name,action=action["id"]):
                    result=assess_person_tier_and_capacity(effective_trust=trust,
                        operational_e=given["operational_E"],action_risk=action["A"],action_class=action["class"])
                    self.assertEqual(result.tier,case["expect"].get("tier",given.get("tier")))
                    self.assertEqual(result.capacity_e,expected["E"])
                    self.assertEqual(result.capacity_passed,expected["capacityPassed"])
                    self.assertEqual(result.silent_veto,expected["silent_veto"])
                    self.assertEqual(result.veto_reason,expected.get("vetoReason"))
        case=cases["PS17-ledger-acts-not-tier-restricted"]
        given=case["given"];expected=case["expect"]
        result=assess_person_tier_and_capacity(effective_trust=given["E_trust"],
            operational_e=given["operational_E"],action_risk=given["act"]["A"],ledger_act=given["act"]["kind"])
        self.assertEqual(result.tier_checked,expected["tierChecked"])
        self.assertEqual(result.capacity_passed,expected["capacityPassed"])
        self.assertEqual(result.silent_veto,expected["silent_veto"])

    def test_published_person_directional_import(self):
        from kinetic_trust_library.v3.person_standing import calculate_imported_person_standing
        def imported(**kw):
            args=dict(subject="person:acct:z1:0417",source_zone="zone:blue",receiving_zone="zone:partner",
                exportable_base=66,agreement_exists=True,receiver_signed=True,person_factor=Decimal("0.5"),zone_ceiling=40)
            return calculate_imported_person_standing(**dict(args,**kw))
        self.assertEqual(imported().base_trust,33)
        self.assertEqual(imported(person_factor=1).base_trust,40)
        self.assertEqual(imported(person_factor=0).base_trust,0)
        self.assertTrue(imported(person_factor=0).transferred)
        self.assertFalse(imported(agreement_exists=False,receiver_signed=False,person_factor=None).transferred)
        self.assertEqual(imported(agreement_exists=False,receiver_signed=False,person_factor=None).base_trust,0)
        self.assertFalse(imported(receiver_signed=False).transferred)
        with self.assertRaises(ValidationError):imported(person_factor=Decimal("1.1"))
