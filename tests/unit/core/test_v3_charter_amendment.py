import json
import hashlib
import unittest
from pathlib import Path
from kinetic_trust_library.errors import ValidationError


def fixture():
    return dict(id="amendment:a",rule_id="rule:tool-write",from_version=1,to_version=2,
        proposal_digest="sha256:"+"a"*64,records_cited=("record:1","record:2"),changes_constant=False,
        measurements_cited=(),effects=("ordinary-change",),notice_opened_at=0,notice_closed_at=30*86400,
        voted_at=31*86400,ratification_closed_at=45*86400,approvers=("council:1","council:2","council:3","council:4"),
        vote_anchor="audit:vote",governor_anchor="audit:governor",governor_decision="permit",governor_demand=25,governor_capacity=72)


class CharterAmendmentTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        raw = (Path(__file__).parents[3] / "spec/proposals/charter-amendment-v1.json").read_bytes()
        if hashlib.sha256(raw).hexdigest() != "513592d36cc37659a5ee0112d2d2b53e639a29596aff7303031f88435afa4650":
            raise AssertionError("charter-amendment-v1 differs from RFC v3.0.0")
        cls.cases = {c["id"][:4]: (c["given"], c["expect"]) for c in json.loads(raw)["vectors"]}

    def evaluate(self,record=None,started=46*86400,rule_id="rule:tool-write",**overrides):
        from kinetic_trust_library.v3.charter_amendment import assess_forward_amendment
        policy=dict(external_reviewers=("reviewer:outside",),notice_minimum_seconds=30*86400,ratification_minimum_seconds=14*86400,approval_numerator=4,approval_denominator=5)
        policy.update(overrides)
        return assess_forward_amendment(fixture() if record is None else record,evaluation_started_at=started,
            council_members=tuple("council:"+str(i) for i in range(1,6)),measurement_sources=("zone-records",),
            expected_rule_id=rule_id,expected_from_version=1,**policy)

    def test_forward_only_and_ambiguous_timestamp_has_no_fallback(self):
        r=self.evaluate();self.assertTrue(r.valid);self.assertEqual(r.version_for_evaluation,2)
        self.assertFalse(r.action_permitted);self.assertFalse(r.retroactive_breach);self.assertFalse(r.reevaluate_inflight)
        self.assertEqual(self.evaluate(started=44*86400).version_for_evaluation,1)
        self.assertIsNone(self.evaluate(started=45*86400).version_for_evaluation)

    def test_missing_records_or_constant_measurements_preserve_old_rule(self):
        record=fixture();record["records_cited"]=()
        r=self.evaluate(record);self.assertFalse(r.valid);self.assertEqual(r.version_for_evaluation,1)
        record=fixture();record["changes_constant"]=True
        self.assertFalse(self.evaluate(record).valid)
        record["measurements_cited"]=(dict(id="measure:a",source="zone-records",anchor="audit:measure"),)
        self.assertTrue(self.evaluate(record).valid)
        record["measurements_cited"][0]["source"]="source:unapproved"
        self.assertFalse(self.evaluate(record).valid)

    def test_full_council_basis_and_minimum_clocks(self):
        for patch in (dict(approvers=("council:1","council:2","council:3")),dict(notice_closed_at=29*86400),
                dict(ratification_closed_at=44*86400),dict(governor_decision="deny"),dict(governor_demand=80),dict(governor_capacity=0)):
            with self.subTest(patch=patch):self.assertFalse(self.evaluate(dict(fixture(),**patch)).valid)
        with self.assertRaises(ValidationError):self.evaluate(dict(fixture(),approvers=("council:1",)*4))

    def test_stricter_installed_charter_cannot_be_replaced_by_baseline(self):
        self.assertFalse(self.evaluate(notice_minimum_seconds=90*86400).valid)
        self.assertFalse(self.evaluate(approval_numerator=1,approval_denominator=1).valid)
        self.assertFalse(self.evaluate(ratification_minimum_seconds=30*86400).valid)
        with self.assertRaises(ValidationError):self.evaluate(notice_minimum_seconds=0)
        with self.assertRaises(ValidationError):self.evaluate(approval_numerator=1,approval_denominator=2)

    def test_predecessor_and_reference_inventory_cannot_be_substituted(self):
        with self.assertRaises(ValidationError):self.evaluate(dict(fixture(),from_version=3,to_version=4))
        with self.assertRaises(ValidationError):self.evaluate(dict(fixture(),rule_id="rule:other"))
        with self.assertRaises(ValidationError):self.evaluate(dict(fixture(),records_cited=("record:1","record:1")))
        with self.assertRaises(ValidationError):self.evaluate(dict(fixture(),effects=("unclassified-effect",)))

    def test_protected_classified_changes_are_void_even_after_unanimous_vote(self):
        from kinetic_trust_library.v3.charter_amendment import PROTECTED_EFFECTS
        for effect in PROTECTED_EFFECTS:
            r=self.evaluate(dict(fixture(),effects=(effect,),approvers=tuple("council:"+str(i) for i in range(1,6))))
            with self.subTest(effect=effect):
                self.assertTrue(r.void);self.assertFalse(r.valid);self.assertEqual(r.version_for_evaluation,1)

    def test_am07_to_am15_and_am17_am18_forward_amendments(self):
        # The trusted provider classifies the effect of the actual proposal.
        effects = {
            "AM12": "remove-amendment-route", "AM13": "disable-declared-recurrence",
            "AM14": "override-veto", "AM15": "change-repair-invariants",
            "AM17": "change-declared-recurrence", "AM18": "change-declared-recurrence",
        }
        for case, (given, expected) in self.cases.items():
            if "amendment" not in given or case == "AM10":
                continue
            with self.subTest(case=case):
                amendment = given["amendment"]
                record = fixture()
                record.update(rule_id=amendment["target"], records_cited=tuple(amendment["recordsCited"]),
                    effects=(effects.get(case, "ordinary-change"),),
                    changes_constant=amendment["target"].startswith("profile."),
                    measurements_cited=tuple(dict(m, anchor="audit:"+m["id"])
                                             for m in amendment.get("measurementsCited", [])),
                    approvers=tuple(f"council:{i+1}" for i in range(amendment["vote"]["for"])))
                if "governor" in given:
                    record.update(governor_demand=given["governor"]["A"], governor_capacity=given["governor"]["E_trust"])
                result = self.evaluate(record, rule_id=amendment["target"])
                self.assertEqual(result.void, expected.get("void", False))
                self.assertEqual(result.valid, expected.get("valid", expected.get("made", False)))
                self.assertEqual(result.version_for_evaluation, 2 if result.valid else 1)
                self.assertFalse(result.action_permitted)

    def test_am10_forward_selection_uses_start_not_completion(self):
        given, expected = self.cases["AM10"]
        change = given["amendment"]
        record = dict(fixture(), rule_id=change["target"], from_version=change["from"], to_version=change["to"])
        for act in given["acts"]:
            offset = int(act["evaluationBegan"].removeprefix(change["ratifiedAt"]).removesuffix("s"))
            result = self.evaluate(record, record["ratification_closed_at"] + offset, rule_id=change["target"])
            self.assertEqual(result.version_for_evaluation, expected[act["id"]]["ruleVersion"])
            self.assertFalse(result.reevaluate_inflight)
            self.assertFalse(result.retroactive_breach)

    def test_veto_waiver_and_delegation_are_void_like_an_override(self):
        for effect in ("waive-veto", "delegate-veto", "override-veto"):
            with self.subTest(effect=effect):
                result = self.evaluate(dict(fixture(), effects=("ordinary-change", effect)))
                self.assertTrue(result.void)
                self.assertEqual(result.version_for_evaluation, 1)

    def council(self, size, votes, external_reviewers=("reviewer:outside",), **changes):
        from kinetic_trust_library.v3.charter_amendment import assess_forward_amendment
        members = tuple(f"council:{i}" for i in range(1, size + 1))
        return assess_forward_amendment(dict(fixture(), approvers=members[:votes], **changes), evaluation_started_at=46*86400,
            council_members=members, measurement_sources=("zone-records",), expected_rule_id="rule:tool-write",
            external_reviewers=external_reviewers, expected_from_version=1, notice_minimum_seconds=30*86400, ratification_minimum_seconds=14*86400,
            approval_numerator=4, approval_denominator=5)

    def test_reducing_transparency_or_accountability_needs_ninety_percent(self):
        for effect in ("reduce-transparency", "reduce-governor-accountability"):
            for effects in ((effect,), ("ordinary-change", effect)):
                with self.subTest(effects=effects):
                    self.assertFalse(self.council(10, 8, effects=effects).valid)
                    self.assertFalse(self.council(19, 17, effects=effects).valid)
                    self.assertTrue(self.council(10, 9, effects=effects).valid)
        self.assertTrue(self.council(10, 8).valid)
        # A constrained change is refused, not void: the RFC allows it under its condition.
        self.assertFalse(self.council(10, 8, effects=("reduce-transparency",)).void)

    def test_changing_the_dispute_process_needs_an_external_review(self):
        effects = ("change-dispute-process",)
        review = dict(reviewer="reviewer:outside", proposal_digest=fixture()["proposal_digest"], anchor="audit:review", completed_at=31*86400-1)
        self.assertFalse(self.council(5, 5, effects=effects).valid)
        self.assertFalse(self.council(5, 5, effects=effects, external_review=None).valid)
        self.assertTrue(self.council(5, 4, effects=effects, external_review=review).valid)
        self.assertFalse(self.council(5, 5, effects=effects, external_review=dict(review, reviewer="council:5")).valid)
        self.assertFalse(self.council(5, 5, effects=effects, external_review=dict(review, completed_at=31*86400)).valid)
        # The caller names who is outside. Not being on the council does not show it.
        self.assertFalse(self.council(5, 5, effects=effects, external_review=dict(review, reviewer="employee:1")).valid)
        self.assertFalse(self.council(5, 5, effects=effects, external_review=review, external_reviewers=()).valid)
        with self.assertRaises(ValidationError):
            self.council(5, 5, effects=effects, external_review=review, external_reviewers=("reviewer:outside", "council:5"))
        # A review of an earlier proposal does not cover this one.
        self.assertFalse(self.council(5, 5, effects=effects, external_review=dict(review, proposal_digest="sha256:"+"b"*64)).valid)
        without = {name: value for name, value in review.items() if name != "proposal_digest"}
        for broken in (dict(review, anchor="audit:vote"), dict(review, extra=1), dict(review, completed_at="now"), "yes",
                       without, dict(review, proposal_digest="other")):
            with self.subTest(broken=broken), self.assertRaises(ValidationError):
                self.council(5, 5, effects=effects, external_review=broken)

    def test_raising_e_base_limits_needs_an_impact_assessment(self):
        effects = ("increase-e-base-limits",)
        assessment = dict(proposal_digest=fixture()["proposal_digest"], anchor="audit:impact", completed_at=31*86400-1)
        self.assertFalse(self.council(5, 5, effects=effects).valid)
        self.assertTrue(self.council(5, 4, effects=effects, impact_assessment=assessment).valid)
        self.assertFalse(self.council(5, 5, effects=effects, impact_assessment=dict(assessment, completed_at=31*86400)).valid)
        for broken in (dict(assessment, anchor=""), dict(assessment, anchor="audit:governor"), {}, True):
            with self.subTest(broken=broken), self.assertRaises(ValidationError):
                self.council(5, 5, effects=effects, impact_assessment=broken)
        self.assertFalse(self.council(5, 5, effects=effects, impact_assessment=dict(assessment, proposal_digest="sha256:"+"b"*64)).valid)

    def test_each_piece_of_evidence_has_its_own_record(self):
        effects = ("change-dispute-process", "increase-e-base-limits")
        common = dict(proposal_digest=fixture()["proposal_digest"], completed_at=31*86400-1)
        review = dict(common, reviewer="reviewer:outside", anchor="audit:review")
        measured = (dict(id="measure:a", source="zone-records", anchor="audit:measure"),)
        self.assertTrue(self.council(5, 5, effects=effects, external_review=review, measurements_cited=measured,
                                     impact_assessment=dict(common, anchor="audit:impact")).valid)
        for shared in ("audit:review", "audit:measure"):
            with self.subTest(shared=shared), self.assertRaises(ValidationError):
                self.council(5, 5, effects=effects, external_review=review, measurements_cited=measured,
                             impact_assessment=dict(common, anchor=shared))
