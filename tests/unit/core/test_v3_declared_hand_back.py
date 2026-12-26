"""Hand-back policies must keep the settings that the deployment declares."""
from copy import deepcopy
from dataclasses import replace
from importlib.util import find_spec
import json
import unittest

from kinetic_trust_library.errors import ValidationError

TERMS = dict(reissue_min_seconds=10, escalation_cap=2, window_seconds=100, ack_sla_seconds=60)
DECLARED = dict(
    default_endpoint="channel:default",
    recipients=[dict(recipient="channel:delegator", capacity_binding="capacity:declared")],
    classes={name: dict(TERMS) for name in ("logistics", "coordination", "relational")},
    decision_review=dict(sampling_rate=0.1, triggers=["incident"], uniform_approval_threshold=20),
    ledger=dict(owner="authority:hysteresis", retention_days=30),
)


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

    def test_mint_refusal_default_endpoint(self):
        from tests.unit.core.test_v3_mint_stop import fixture
        verifier = fixture()["v"]
        replace(verifier, hand_back_verifier=self.declare(verifier.hand_back_verifier))
        self.assert_differs(lambda: replace(verifier, hand_back_verifier=self.declare(
            verifier.hand_back_verifier, default_endpoint="channel:other")))


if __name__ == "__main__":
    unittest.main()
