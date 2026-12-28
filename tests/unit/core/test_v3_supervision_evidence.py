"""A middle supervision level needs evidence that the supervision took place (KTP-ENFORCE, Enforcement Flow)."""
from dataclasses import replace
from importlib.util import find_spec
import json
import unittest

from kinetic_trust_library.errors import ValidationError
from tests.unit.core._v3_supervision_fixture import (
    OFFICER, OTHER_PEER, PEER, SELF, Supervising, participant, person_who_supervises)

INSTALLED = all(find_spec(name) for name in ("rfc8785", "jsonschema", "cryptography"))
MIDDLE = ("metacognitive", "assisted", "regulated")
PERSON = "urn:person:supervisor"
BANDS = dict(veto=.1, assisted_floor=.2, metacognitive_floor=.4, allow=.5)
DEMANDS = dict(stable=12, metacognitive=17, assisted=20, regulated=26)


def deployed(demand=12, **options):
    """Return a deployment whose declared margins reach every level. Effective trust is exactly 30."""
    from tests.unit.core._v3_native_fixture import NativeDeployment, history
    edit = options.pop("edit", lambda deployment: None)

    def declare(deployment):
        deployment["envelope_thresholds"] = dict(m_veto=.1, m_allow=.5)
        edit(deployment)
    installed = NativeDeployment(edit=declare, thresholds=BANDS, **options)
    installed.history = history((100, 0.9, "CRISIS", 0.999))
    installed.demand = demand
    return installed


def supervised_by_a_person(level="regulated", conformance=2):
    """Return a deployment in which one person supervises this level, and its policy."""
    from tests.unit.core._v3_native_fixture import digest
    human = person_who_supervises(deployed().operation, level)

    def edit(deployment):
        profile = human["profile"]
        deployment["human_policy"] = dict(mode="operation-eligibility-v1", profile_id=profile["profile_id"],
                                          version=profile["version"], digest=digest(profile))
    installed = deployed(DEMANDS[level], edit=edit, level=conformance)
    return installed, Supervising(installed.operation, installed.deployment, human=human,
                                  **{level: (PERSON,)})


@unittest.skipUnless(INSTALLED, "install v3-proofs")
class SupervisionEvidenceTests(unittest.TestCase):
    def setUp(self):
        self.installed = deployed()
        self.policy = Supervising(self.installed.operation, self.installed.deployment)

    def assertOpen(self, result, reason, message=None):
        self.assertEqual((result.reason, result.satisfied, result.expires_at), (reason, False, None), message)

    def test_each_level_is_satisfied_by_its_own_evidence(self):
        for level, count in zip(MIDDLE, (1, 2, 1)):
            with self.subTest(level=level):
                result = self.policy.evaluate(level)
                self.assertEqual((result.reason, result.satisfied, result.level), ("SUPERVISION_SATISFIED", True, level))
                self.assertEqual((len(result.statements), result.expires_at), (count, 1060))
        self.policy.state = dict(expires_at=1005)
        self.assertEqual(self.policy.evaluate("regulated").expires_at, 1005)
        self.policy.state = {}
        first, second = self.policy.statements("assisted")
        self.assertEqual(self.policy.evaluate("assisted", (first, (OTHER_PEER, self.policy.sign(OTHER_PEER, "assisted", exp=1003)))).expires_at, 1003)

    def test_one_level_never_stands_in_for_another(self):
        for level in MIDDLE:
            for other in MIDDLE:
                if other != level:
                    with self.subTest(level=level, other=other):
                        self.assertOpen(self.policy.evaluate(level, self.policy.statements(other)), "SUPERVISION_REQUIRED")
        # Even a supervisor of both levels has to state which one was approved.
        self.policy.profile["participants"]["regulated"] = [participant(PEER, "regulated")]
        self.assertOpen(self.policy.evaluate("regulated", ((PEER, self.policy.sign(PEER, "assisted")),)), "SUPERVISION_REQUIRED")

    def test_everyone_whom_the_level_asks_must_agree(self):
        first, second = self.policy.statements("assisted")
        for given in ((), (first,), (second,)):
            result = self.policy.evaluate("assisted", given)
            self.assertOpen(result, "SUPERVISION_REQUIRED")
            self.assertEqual(len(result.statements), len(given))
        refusal = (OTHER_PEER, self.policy.sign(OTHER_PEER, "assisted", favorable=False))
        self.assertOpen(self.policy.evaluate("assisted", (first, refusal)), "SUPERVISION_REFUSED")
        self.assertOpen(self.policy.evaluate("assisted", (refusal,)), "SUPERVISION_REFUSED")
        # Nobody asked this one, so the statement changes nothing.
        stranger = ("urn:peer:stranger", self.policy.sign("urn:peer:stranger", "assisted", favorable=False))
        self.assertTrue(self.policy.evaluate("assisted", (first, second, stranger)).satisfied)

    def test_a_statement_covers_exactly_this_action_now(self):
        other = "sha256:" + "0" * 64
        for level in MIDDLE:
            for change in (dict(kind="other"), dict(participant_id="urn:peer:other"), dict(level="stable"), dict(operation_digest=other),
                           dict(actor="agent:guarantor:7gen:optimized:ffffffff"), dict(cnf_jkt="other"), dict(grant_digest=other),
                           dict(zone_id="zone:other"), dict(topology_epoch=4), dict(iat=1001), dict(exp=1000), dict(iat=400, exp=1001),
                           dict(iat=True), dict(exp=1060.5), dict(jti=""), dict(jti=7), dict(favorable=1), dict(extra=1)):
                with self.subTest(level=level, change=change):
                    self.assertOpen(self.policy.evaluate(level, **change), "SUPERVISION_REQUIRED")
        self.assertTrue(self.policy.evaluate("regulated", iat=401, exp=1001).satisfied)

    def test_the_signer_is_the_one_who_was_asked(self):
        first = (PEER, self.policy.sign(PEER, "assisted"))
        # The other peer never signed, whatever name the statement carries.
        for forged in (self.policy.sign(PEER, "assisted"), self.policy.sign(PEER, "assisted", participant_id=OTHER_PEER), b"noise", b""):
            self.assertOpen(self.policy.evaluate("assisted", (first, (OTHER_PEER, forged))), "SUPERVISION_REQUIRED")
        for change in (dict(key_id="key:" + PEER), dict(key_id="proof-key"), dict(key_id=""), dict(profile_digest="other"),
                       dict(evidence_bytes=b""), dict(payload_bytes="text"), dict(participant_id=PEER)):
            self.policy.signers = {OTHER_PEER: change}
            with self.subTest(change=change):
                self.assertOpen(self.policy.evaluate("assisted"), "SUPERVISION_REQUIRED")
        self.policy.signers = {}
        # The modeled signature check ignores line breaks, so only the size differs.
        for padding, reason in ((10, "SUPERVISION_SATISFIED"), (262144, "SUPERVISION_REQUIRED")):
            given = tuple((name, raw + b"\n" * padding) for name, raw in self.policy.statements("regulated"))
            self.assertEqual(self.policy.evaluate("regulated", given).reason, reason)
        # Only the agent's own proof key makes a self-check.
        self.policy.signers = {SELF: dict(key_id="key:other")}
        self.assertOpen(self.policy.evaluate("metacognitive"), "SUPERVISION_REQUIRED")

    def test_supervisors_must_be_authorized_and_independent_now(self):
        for standing in (dict(authorized=False, independent=True), dict(authorized=True, independent=False),
                         dict(authorized=1, independent=True), dict(authorized=True), None):
            self.policy.standing = {OTHER_PEER: standing}
            with self.subTest(standing=standing):
                self.assertOpen(self.policy.evaluate("assisted"), "SUPERVISION_UNAVAILABLE")

    def test_no_current_state_gives_no_verdict(self):
        for change in (dict(checked_at=999), dict(expires_at=1000), dict(level="regulated"), dict(operation_digest="sha256:" + "0" * 64),
                       dict(deployment_digest="other"), dict(profile_digest="other"), dict(actor="other"), dict(cnf_jkt=""),
                       dict(grant_digest="other"), dict(topology_epoch=-1), dict(participants={}), dict(extra=1)):
            self.policy.state = change
            with self.subTest(change=change):
                self.assertOpen(self.policy.evaluate("assisted"), "SUPERVISION_UNAVAILABLE")
        self.policy.state = {}
        self.assertOpen(self.policy.evaluate("assisted", healthy=False), "SUPERVISION_UNAVAILABLE")
        self.policy.unavailable = True
        self.assertOpen(self.policy.evaluate("assisted"), "SUPERVISION_UNAVAILABLE")

    def test_a_level_without_an_independent_supervisor_stays_closed(self):
        self.policy.profile["participants"]["regulated"] = []
        self.assertOpen(self.policy.evaluate("regulated"), "SUPERVISION_UNAVAILABLE")
        self.policy.profile["participants"]["regulated"] = [participant(self.policy.operation["actor"], "regulated")]
        self.assertOpen(self.policy.evaluate("regulated"), "SUPERVISION_UNAVAILABLE")
        # Neither case needs the source.
        self.assertEqual(self.policy.asked, [])

    def test_a_person_must_be_eligible_to_supervise_this_action(self):
        for level in ("assisted", "regulated"):
            with self.subTest(level=level):
                _, policy = supervised_by_a_person(level)
                result = policy.evaluate(level)
                self.assertEqual((result.reason, [item.reason for item in result.human]), ("SUPERVISION_SATISFIED", ["HUMAN_ELIGIBLE"]))
                self.assertEqual(json.loads(policy.human["asked"]), dict(
                    policy.operation, subject=PERSON, actor=PERSON, operation="urn:operation:supervise", parameters=dict(
                        level=level, operation=policy.operation["operation"], parameters=policy.operation["parameters"])))
        self.assertOpen(policy.evaluate("regulated", claims=()), "SUPERVISION_REQUIRED")
        policy.state = dict(expires_at=1400)
        self.assertEqual(policy.evaluate("regulated", exp=1500).expires_at, 1100)
        policy.human["context"]["active_grants"] = {}
        self.assertOpen(policy.evaluate("regulated"), "SUPERVISION_REQUIRED")
        policy.human["context"]["checked_at"] = 999
        self.assertOpen(policy.evaluate("regulated"), "SUPERVISION_UNAVAILABLE")

    def test_installation(self):
        import rfc8785
        profile = self.policy.profile
        people = dict(profile["participants"], regulated=[participant(PERSON, "regulated", "human")])
        for change in (dict(id=""), dict(version=0), dict(zone_id=""), dict(deployment_digest="other"), dict(extra=1),
                       dict(maximum_statement_seconds=0), dict(monitoring_scope=""), dict(response_authority=""), dict(conflict_policy_id=""),
                       dict(human_operation="urn:operation:supervise"), dict(participants=dict(assisted=[])),
                       dict(participants=people), dict(participants=people, human_operation="urn:operation:supervise"),
                       dict(participants=dict(profile["participants"], assisted=[participant(PEER), participant(PEER)])),
                       *(dict(participants=dict(profile["participants"], assisted=wrong)) for wrong in (
                           {}, [participant(PEER, "regulated")], [dict(participant(PEER), extra=1)], [dict(participant(PEER), id="")],
                           [dict(participant(PEER), kind="other")],
                           # A person is never "automated": that would skip the eligibility check.
                           [dict(participant(PEER), id="person:alice")], [dict(participant(PEER), id="PERSON:alice")]))):
            with self.subTest(change=change), self.assertRaises(ValidationError):
                replace(self.policy.verifier, profile_bytes=rfc8785.dumps(profile | change))
        for change in (dict(context_source=object()), dict(statement_adapter=object()), dict(algorithm="md5"), dict(human_verifier=object()),
                       dict(deployment_profile_bytes=b"{}"), dict(profile_bytes="text")):
            with self.subTest(change=list(change)), self.assertRaises(ValidationError):
                replace(self.policy.verifier, **change)
        _, policy = supervised_by_a_person()
        for change in (dict(human_operation=None), dict(human_operation="not a URI"),
                       dict(zone_id="zone:other")):
            with self.subTest(change=change), self.assertRaises(ValidationError):
                replace(policy.verifier, profile_bytes=rfc8785.dumps(policy.profile | change))
        foreign = replace(policy.verifier.human_verifier, deployment_profile_bytes=rfc8785.dumps(dict(
            policy.deployment, envelope_thresholds=dict(m_veto=.1, m_allow=.6))))
        for wrong in (None, object(), foreign):
            with self.assertRaises(ValidationError):
                replace(policy.verifier, human_verifier=wrong)

    def test_arguments_and_sources(self):
        from kinetic_trust_library.v3.supervision_evidence import SupervisionAssessment
        for level in ("stable", "silent_veto", "other", None):
            with self.subTest(level=level), self.assertRaises(ValidationError):
                self.policy.evaluate(level, ())
        pair = self.policy.statements("regulated")[0]
        for wrong in ([pair], (pair, pair), (pair[0],), ((pair[0], "text"),), ((7, pair[1]),)):
            with self.assertRaises(ValidationError):
                self.policy.evaluate("regulated", wrong)
            with self.assertRaises(ValidationError):
                self.policy.evaluate("regulated", claims=wrong)
        broken = type("Broken", (), dict(resolve=lambda self, **facts: b""))()
        with self.assertRaisesRegex(ValidationError, "source"):
            replace(self.policy.verifier, context_source=broken).evaluate(
                (), level="regulated", actual_operation=self.policy.operation, evaluated_at=1000, clock_healthy=True)
        with self.assertRaises(TypeError):
            SupervisionAssessment()


@unittest.skipUnless(INSTALLED, "install v3-proofs")
class SupervisedEvaluationTests(unittest.TestCase):
    """The complete evaluation accepts a middle level only with this evidence."""

    def supervised(self, level, statements=None, **options):
        installed = deployed(DEMANDS[level], **options)
        installed.supervision = Supervising(installed.operation, installed.deployment)
        installed.supervision_evidence = dict(
            supervision_statements=installed.supervision.statements(level) if statements is None else statements)
        return installed

    def test_a_middle_level_without_a_policy_is_refused(self):
        for level in MIDDLE:
            result = deployed(DEMANDS[level]).evaluate()
            self.assertEqual((result.reason, result.supervision, result.expires_at), ("SUPERVISION_POLICY_REQUIRED", level, None))
            self.assertIn("supervision", result.checks_not_installed)
        self.assertEqual(deployed().evaluate().reason, "NATIVE_PREREQUISITES_VALID")

    def test_evidence_opens_the_level(self):
        for level in MIDDLE:
            with self.subTest(level=level):
                installed = self.supervised(level)
                result = installed.evaluate()
                self.assertEqual((result.reason, result.supervision, result.expires_at), ("NATIVE_PREREQUISITES_VALID", level, 1006))
                self.assertEqual((result.supervision_evidence.level, result.supervision_evidence.satisfied), (level, True))
                self.assertNotIn("supervision", result.checks_not_installed)
                installed.supervision.state = dict(expires_at=1002)
                self.assertEqual(installed.evaluate().expires_at, 1002)
        _, policy = supervised_by_a_person()
        installed, _ = supervised_by_a_person()
        installed.supervision = policy
        installed.supervision_evidence = dict(supervision_statements=policy.statements("regulated"), supervision_human_claims=policy.claims())
        self.assertEqual(installed.evaluate().reason, "NATIVE_PREREQUISITES_VALID")

    def test_an_approval_belongs_to_the_current_topology(self):
        installed = self.supervised("regulated")
        self.assertEqual(installed.evaluate().ambient.topology_epoch, 5)
        installed.supervision.state = dict(topology_epoch=999)
        installed.supervision_evidence = dict(supervision_statements=installed.supervision.statements("regulated", topology_epoch=999))
        result = installed.evaluate()
        self.assertEqual((result.reason, result.supervision, result.expires_at), ("SUPERVISION_UNAVAILABLE", "regulated", None))

    def test_a_refusal_keeps_the_level_that_was_asked(self):
        installed = self.supervised("regulated", ())
        result = installed.evaluate()
        self.assertEqual((result.reason, result.supervision), ("SUPERVISION_REQUIRED", "regulated"))
        self.assertFalse(result.supervision_evidence.satisfied)
        installed.supervision_evidence = dict(supervision_statements=installed.supervision.statements("regulated", favorable=False))
        self.assertEqual(installed.evaluate().reason, "SUPERVISION_REFUSED")
        installed.supervision.unavailable = True
        self.assertEqual(installed.evaluate().reason, "SUPERVISION_UNAVAILABLE")

        def outage(**facts):
            raise ConnectionError("fixture outage")
        installed.supervision.resolve = outage
        result = installed.evaluate()
        self.assertEqual((result.reason, result.supervision, result.supervision_evidence), ("SUPERVISION_UNAVAILABLE", "regulated", None))

    def test_stable_needs_no_supervisor_and_a_veto_has_none(self):
        installed = self.supervised("stable", ())
        result = installed.evaluate()
        self.assertEqual((result.reason, result.supervision_evidence), ("NATIVE_PREREQUISITES_VALID", None))
        installed.demand = 28
        installed.supervision_evidence = dict(supervision_statements=installed.supervision.statements("regulated"))
        self.assertEqual(installed.evaluate().reason, "NATIVE_EVALUATION_RESTRICTED")
        self.assertEqual(installed.supervision.asked, [])

    def test_the_caller_can_raise_the_level_but_not_lower_it(self):
        installed = self.supervised("stable", ())
        for level in MIDDLE:
            installed.supervision_evidence = dict(minimum_supervision=level)
            result = installed.evaluate()
            self.assertEqual((result.reason, result.supervision), ("SUPERVISION_REQUIRED", level))
            installed.supervision_evidence["supervision_statements"] = installed.supervision.statements(level)
            self.assertEqual(installed.evaluate().reason, "NATIVE_PREREQUISITES_VALID")
        installed = self.supervised("regulated")
        installed.supervision_evidence["minimum_supervision"] = "metacognitive"
        self.assertEqual(installed.evaluate().supervision, "regulated")
        for wrong in ("silent_veto", "other", None):
            installed.supervision_evidence["minimum_supervision"] = wrong
            with self.assertRaises(ValidationError):
                installed.evaluate()

    def test_wrong_arguments_never_hide_behind_an_earlier_refusal(self):
        installed = self.supervised("stable", ())
        installed.demand = 28
        for wrong in (dict(minimum_supervision="other"), dict(supervision_statements=[]), dict(supervision_human_claims=[])):
            installed.supervision_evidence = wrong
            with self.subTest(wrong=wrong), self.assertRaises(ValidationError):
                installed.evaluate()

    def test_an_earlier_gate_keeps_its_own_reason(self):
        from tests.unit.core.test_v3_adjudication import fixture
        installed = self.supervised("regulated", ())
        gate = fixture(installed.operation, installed.deployment, 1000)
        result = installed.evaluate(change_policy=lambda policy: replace(policy, adjudication_verifier=gate["verifier"]))
        self.assertEqual((result.reason, result.supervision, installed.supervision.asked), ("ADJ_GATE_UNSATISFIED", "regulated", []))
        installed.supervision_evidence["minimum_supervision"] = "regulated"
        installed.demand = DEMANDS["stable"]
        result = installed.evaluate(change_policy=lambda policy: replace(policy, adjudication_verifier=gate["verifier"]))
        self.assertEqual((result.reason, result.supervision), ("ADJ_GATE_UNSATISFIED", "regulated"))

    def test_the_policy_belongs_to_this_deployment(self):
        import rfc8785
        from kinetic_trust_library.v3.demand_supplier import _digest
        installed = self.supervised("stable", ())
        other = deployed(edit=lambda deployment: deployment.update(profile_id="urn:fixture:other"))
        for wrong in (Supervising(other.operation, other.deployment), Supervising(installed.operation, installed.deployment, zone="zone:other")):
            with self.assertRaises(ValidationError):
                installed.evaluate(change_policy=lambda policy: replace(policy, supervision_verifier=wrong.verifier))
        weaker, policy = supervised_by_a_person(conformance=1)
        weaker.supervision = policy
        with self.assertRaisesRegex(ValidationError, "supervision policy"):
            weaker.evaluate()
        strong = replace(installed.supervision.verifier, algorithm="sha384", profile_bytes=rfc8785.dumps(dict(
            installed.supervision.profile, deployment_digest=_digest(installed.deployment, "sha384"))))
        for wrong in (object(), strong):
            with self.assertRaises(ValidationError):
                installed.evaluate(change_policy=lambda policy: replace(policy, supervision_verifier=wrong))


if __name__ == "__main__":
    unittest.main()
