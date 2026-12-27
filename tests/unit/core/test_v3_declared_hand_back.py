"""Hand-back policies must keep the settings that the deployment declares."""
from copy import deepcopy
from dataclasses import replace
from importlib.util import find_spec
import json
import unittest

from kinetic_trust_library.errors import ValidationError
from tests.unit.core._v3_hand_back_declaration import DECLARED, TERMS


@unittest.skipUnless(all(find_spec(n) for n in ("rfc8785", "jsonschema", "cryptography")), "install v3-proofs")
class DeclaredHandBackTests(unittest.TestCase):
    def declare(self, verifier, **changes):
        import rfc8785
        deployment = json.loads(verifier.deployment_profile_bytes)
        return replace(verifier, deployment_profile_bytes=rfc8785.dumps(
            dict(deployment, hand_back={**deepcopy(DECLARED), **changes})))

    def classes(self, **changes):
        return dict(DECLARED["classes"], coordination=dict(TERMS, **changes))

    def assert_differs(self, build):
        with self.assertRaisesRegex(ValidationError, "declared hand-back"):
            build()

    def test_every_hand_back_policy_requires_the_declaration(self):
        """Installing the capability claims it, so the deployment must declare it."""
        import rfc8785
        from tests.unit.core import (test_v3_bootstrap_hand_back, test_v3_hand_back, test_v3_installed_decision_review,
                                     test_v3_installed_hysteresis)
        installed = dict(
            hand_back=test_v3_hand_back.fixture()[0], bootstrap=test_v3_bootstrap_hand_back.fixture()["v"],
            hysteresis=test_v3_installed_hysteresis.fixture()[0],
            decision_review=test_v3_installed_decision_review.fixture()[0])
        for name, verifier in installed.items():
            deployment = json.loads(verifier.deployment_profile_bytes)
            deployment.pop("hand_back", None)
            with self.subTest(policy=name), self.assertRaisesRegex(ValidationError, "hand_back declaration"):
                replace(verifier, deployment_profile_bytes=rfc8785.dumps(deployment))

    def policies(self):
        """Pair each installed policy with a function that installs it on another deployment."""
        from tests.unit.core import (test_v3_bootstrap_hand_back, test_v3_hand_back, test_v3_hand_back_template,
                                     test_v3_installed_decision_review, test_v3_installed_delivery,
                                     test_v3_installed_hysteresis, test_v3_mint_stop)
        for name, verifier in dict(
                hand_back=test_v3_hand_back.fixture()[0], bootstrap=test_v3_bootstrap_hand_back.fixture()["v"],
                hysteresis=test_v3_installed_hysteresis.fixture()[0],
                decision_review=test_v3_installed_decision_review.fixture()[0]).items():
            yield name, verifier, lambda raw, v=verifier: replace(v, deployment_profile_bytes=raw)
        for name, verifier in dict(
                template=test_v3_hand_back_template.fixture()[0], delivery=test_v3_installed_delivery.fixture()[0],
                mint_stop=test_v3_mint_stop.fixture()["v"]).items():
            yield name, verifier.hand_back_verifier, lambda raw, v=verifier: replace(
                v, hand_back_verifier=replace(v.hand_back_verifier, deployment_profile_bytes=raw))

    def test_every_policy_requires_a_complete_and_valid_declaration(self):
        """No policy may rely on a section that the deployment schema rejects."""
        import rfc8785
        def omit(*path):
            def change(section):
                for name in path[:-1]:
                    section = section[name]
                del section[path[-1]]
            return change

        def assign(value, *path):
            def change(section):
                for name in path[:-1]:
                    section = section[name]
                section[path[-1]] = value
            return change
        invalid = {
            **{"omitted " + name: omit(name) for name in DECLARED},
            **{"omitted ledger " + name: omit("ledger", name) for name in DECLARED["ledger"]},
            **{"omitted review " + name: omit("decision_review", name) for name in DECLARED["decision_review"]},
            **{"omitted class " + name: omit("classes", name) for name in DECLARED["classes"]},
            **{"omitted term " + name: omit("classes", "relational", name) for name in TERMS},
            "omitted capacity binding": omit("recipients", 0, "capacity_binding"),
            "empty endpoint": assign("", "default_endpoint"),
            "no recipient": assign([], "recipients"),
            "zero reissue minimum": assign(0, "classes", "coordination", "reissue_min_seconds"),
            "text term": assign("60", "classes", "logistics", "ack_sla_seconds"),
            "boolean term": assign(True, "classes", "logistics", "escalation_cap"),
            "zero sampling rate": assign(0, "decision_review", "sampling_rate"),
            "no trigger": assign([], "decision_review", "triggers"),
            "zero retention": assign(0, "ledger", "retention_days"),
            "null ledger": assign(None, "ledger"),
            "unexpected field": assign("value", "undeclared"),
            "unexpected ledger field": assign("value", "ledger", "undeclared"),
            "unexpected class": assign(dict(TERMS), "classes", "other"),
        }
        for policy, verifier, install in self.policies():
            deployment = json.loads(verifier.deployment_profile_bytes)
            install(rfc8785.dumps(deployment))
            for case, change in invalid.items():
                changed = deepcopy(deployment)
                change(changed["hand_back"])
                with self.subTest(policy=policy, case=case), self.assertRaisesRegex(
                        ValidationError, "invalid deployment hand_back declaration"):
                    install(rfc8785.dumps(changed))
            for case, section in (("list", []), ("text", "declared"), ("empty", {})):
                with self.subTest(policy=policy, case=case), self.assertRaisesRegex(
                        ValidationError, "invalid deployment hand_back declaration"):
                    install(rfc8785.dumps(dict(deployment, hand_back=section)))

    def test_only_the_hand_back_section_must_be_complete(self):
        """A component may still be installed on a deployment that is sparse elsewhere."""
        import rfc8785
        for policy, verifier, install in self.policies():
            deployment = json.loads(verifier.deployment_profile_bytes)
            section = dict(deployment["hand_back"], hostile_facing_surfaces=["surface:public"])
            section["classes"] = dict(section["classes"], logistics=dict(
                section["classes"]["logistics"], reissue_min_seconds=0))
            with self.subTest(policy=policy):
                install(rfc8785.dumps(dict(id=deployment.get("id", "deployment:sparse"), hand_back=section)))

    def test_decision_review_schedule(self):
        import rfc8785
        from tests.unit.core.test_v3_installed_decision_review import fixture
        verifier = fixture()[0]
        profile = json.loads(verifier.profile_bytes)
        rate = profile["sampling_rate"]["numerator"] / profile["sampling_rate"]["denominator"]
        matching = dict(sampling_rate=rate, triggers=profile["outcome_triggers"],
                        uniform_approval_threshold=profile["uniform_approval_threshold"])
        declare = lambda **changes: self.declare(verifier, decision_review=dict(matching, **changes))
        declare()
        declare(sampling_rate=rate / 2, uniform_approval_threshold=matching["uniform_approval_threshold"] + 1)
        self.assert_differs(lambda: declare(triggers=[*matching["triggers"], "another-outcome"]))
        self.assert_differs(lambda: declare(uniform_approval_threshold=matching["uniform_approval_threshold"] - 1))
        self.assert_differs(lambda: declare(sampling_rate=(1 + rate) / 2))
        # The deployment schema lets a single uniform approval be a finding.
        self.assert_differs(lambda: declare(uniform_approval_threshold=1))
        strictest = dict(profile, uniform_approval_threshold=1)
        verifier = replace(verifier, profile_bytes=rfc8785.dumps(strictest))
        declare(uniform_approval_threshold=1)

    def test_class_floor_and_acknowledgment_ceiling(self):
        from tests.unit.core.test_v3_hand_back import fixture
        verifier = fixture()[0]
        self.declare(verifier)
        # A stricter policy may wait longer and ask for an earlier reply.
        self.declare(verifier, classes=self.classes(reissue_min_seconds=9, ack_sla_seconds=61))
        self.assert_differs(lambda: self.declare(verifier, classes=self.classes(reissue_min_seconds=86400)))
        self.assert_differs(lambda: self.declare(verifier, classes=self.classes(ack_sla_seconds=59)))

    def test_recipient_must_be_declared(self):
        import rfc8785
        from kinetic_trust_library.v3.demand_supplier import _digest
        from tests.unit.core.test_v3_hand_back import fixture
        verifier, state, wire, operation, _, now, _ = fixture()
        for recipient, valid in (("channel:delegator", True), ("channel:other", False)):
            installed = self.declare(verifier, recipients=[dict(recipient=recipient, capacity_binding="c")])
            state["deployment_digest"] = _digest(json.loads(installed.deployment_profile_bytes), "sha256")
            result = installed.evaluate(rfc8785.dumps(wire), actual_operation=operation, evaluated_at=now,
                                        clock_healthy=True)
            self.assertIs(result.valid, valid)

    def test_template_with_an_undeclared_recipient_cannot_support_clearance(self):
        """Clearance relies on the template, so an unusable return path must fail there first."""
        from kinetic_trust_library.v3.demand_supplier import _digest
        from tests.unit.core.test_v3_hand_back_template import fixture
        verifier, state, _, _, operation, now, _ = fixture()
        for recipient, valid in (("channel:delegator", True), ("channel:other", False)):
            hand_back = self.declare(verifier.hand_back_verifier, recipients=[
                dict(recipient=recipient, capacity_binding="capacity:declared")])
            state["deployment_digest"] = _digest(json.loads(hand_back.deployment_profile_bytes), "sha256")
            evaluate = lambda: replace(verifier, hand_back_verifier=hand_back).evaluate(
                template_digest=_digest(state["template"], "sha256"), actual_operation=operation, evaluated_at=now,
                clock_healthy=True)
            with self.subTest(recipient=recipient):
                if valid:
                    evaluate()
                else:
                    with self.assertRaisesRegex(ValidationError, "not declared"):
                        evaluate()

    def test_delivery_uses_the_declared_capacity_binding(self):
        import rfc8785
        from kinetic_trust_library.v3.demand_supplier import _digest
        from tests.unit.core.test_v3_installed_delivery import add_attempt, fixture
        for declared, delivered in (("capacity:declared", True), ("capacity:exhausted", False)):
            verifier, state, hand_back_state, wire, operation, now = args = fixture()
            add_attempt(args, accepted=True)
            cap = json.loads(verifier.profile_bytes)["classes"]["Coordination"]["escalation_cap"]
            hand_back = self.declare(
                verifier.hand_back_verifier,
                classes={name: dict(TERMS, escalation_cap=cap) for name in DECLARED["classes"]},
                recipients=[dict(recipient="channel:delegator", capacity_binding=declared)])
            state["deployment_digest"] = hand_back_state["deployment_digest"] = _digest(
                json.loads(hand_back.deployment_profile_bytes), "sha256")
            evaluate = lambda: replace(verifier, hand_back_verifier=hand_back).evaluate(
                rfc8785.dumps(wire), actual_operation=operation, evaluated_at=now, clock_healthy=True)
            with self.subTest(declared=declared):
                if delivered:
                    self.assertTrue(evaluate().effort_current)
                else:
                    with self.assertRaisesRegex(ValidationError, "capacity"):
                        evaluate()

    def test_hysteresis_window_floor_and_ledger_owner(self):
        from tests.unit.core.test_v3_installed_hysteresis import fixture
        verifier = fixture()[0]
        profile = json.loads(verifier.profile_bytes)
        owner = dict(owner=profile["ledger_owner"], retention_days=30)
        window, floor = profile["window_seconds"], profile["classes"]["Coordination"]["minimum_seconds"]
        matching = {name: dict(TERMS, window_seconds=window, reissue_min_seconds=min(
            item["minimum_seconds"] for item in profile["classes"].values())) for name in DECLARED["classes"]}

        def declare(ledger=owner, **changes):
            return self.declare(verifier, ledger=ledger, classes=dict(
                matching, coordination=dict(matching["coordination"], **changes)))
        declare()
        self.assert_differs(lambda: declare(window_seconds=window + 1))
        self.assert_differs(lambda: declare(reissue_min_seconds=floor + 1))
        self.assert_differs(lambda: declare(ledger=dict(owner="authority:other", retention_days=30)))

    def test_delivery_escalation_cap(self):
        import rfc8785
        from kinetic_trust_library.v3.demand_supplier import _digest
        from tests.unit.core.test_v3_installed_delivery import fixture
        verifier = fixture()[0]
        cap = json.loads(verifier.profile_bytes)["classes"]["Coordination"]["escalation_cap"]
        for declared in (cap, cap - 1):
            hand_back = self.declare(verifier.hand_back_verifier, classes={
                name: dict(TERMS, escalation_cap=declared) for name in DECLARED["classes"]})
            build = lambda: replace(verifier, hand_back_verifier=hand_back)
            build() if declared == cap else self.assert_differs(build)

    def test_bootstrap_refusal_terms_and_default_endpoint(self):
        from tests.unit.core.test_v3_bootstrap_hand_back import fixture
        verifier = fixture()["v"]
        self.declare(verifier)
        self.assert_differs(lambda: self.declare(verifier, classes=self.classes(ack_sla_seconds=59)))
        self.assert_differs(lambda: self.declare(verifier, default_endpoint="channel:other"))

    def test_mint_refusal_default_endpoint(self):
        from tests.unit.core.test_v3_mint_stop import fixture
        verifier = fixture()["v"]
        replace(verifier, hand_back_verifier=self.declare(verifier.hand_back_verifier))
        self.assert_differs(lambda: replace(verifier, hand_back_verifier=self.declare(
            verifier.hand_back_verifier, default_endpoint="channel:other")))


if __name__ == "__main__":
    unittest.main()
