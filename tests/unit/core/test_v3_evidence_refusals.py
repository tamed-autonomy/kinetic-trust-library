"""Malformed, contradictory or premature evidence never reads as acceptable."""
from dataclasses import replace
from decimal import Decimal
from importlib.util import find_spec
import json
import unittest

from kinetic_trust_library.errors import ValidationError


@unittest.skipUnless(all(find_spec(n) for n in ("rfc8785", "jsonschema", "cryptography")), "install v3-proofs")
class EvidenceRefusalTests(unittest.TestCase):
    def installed(self, **options):
        from tests.unit.core._v3_native_fixture import NativeDeployment
        return NativeDeployment(**options)

    def test_malformed_required_ceiling_does_not_match_a_missing_one(self):
        import rfc8785
        installed = self.installed()
        issued = installed.issue()
        verifier = installed.proof_verifier(installed.core()[1].roots)
        context = json.loads(verifier.expected_context_bytes)
        for value in (None, "90", True):
            changed = replace(verifier, expected_context_bytes=rfc8785.dumps(
                dict(context, required_ceilings={"undeclared": value})))
            with self.subTest(value=value):
                self.assertEqual(changed.verify(issued.compact, now=1000, clock_healthy=True).reason, "TP_INVARIANT")

    def test_signer_never_sees_claims_that_break_a_proof_invariant(self):
        import rfc8785
        from kinetic_trust_library.v3.native_issuance import InstalledProofIssuer
        installed = self.installed()
        source = installed.claims()[0]
        claims = json.loads(source.produce(evaluated_at=1000))
        claims["ktp"]["e_trust"] = claims["ktp"]["e_base"] + 1
        signed = []

        class Changed:
            def produce(self, *, evaluated_at):
                return rfc8785.dumps(claims)

        class Signer:
            def sign(self, signing_input, **kwargs):
                signed.append(signing_input)
                return installed.sign(signing_input)
        issuer = InstalledProofIssuer(Changed(), Signer(), installed.proof_verifier(source.standing.roots),
                                      "EdDSA", installed.key["kid"])
        with self.assertRaisesRegex(ValidationError, "TP_INVARIANT"):
            issuer.issue(now=1000, clock_healthy=True)
        self.assertEqual(signed, [])

    def test_repeat_breach_keeps_the_reduction_applied_before_it(self):
        from tests.unit.core.test_v3_installed_repair import fixture
        verifier, state, operation, profile, _ = fixture()
        evaluate = lambda: verifier.evaluate(actual_operation=operation, evaluated_at=1000, clock_healthy=True)
        first = state["breaches"][0]
        first.update(record_facts=None, previous_delta="0.4")
        state["breaches"].append(dict(first, breach_anchor="sha256:" + "7" * 64, breached_at=950, previous_delta="0"))
        with self.assertRaisesRegex(ValidationError, "earlier breach"):
            evaluate()
        state["breaches"][1]["previous_delta"] = "0.4"
        self.assertEqual(evaluate().standing_ceiling, 48)
        state["breaches"].reverse()
        self.assertEqual(evaluate().standing_ceiling, 48)

    def test_breaches_in_one_second_are_ordered_by_standing(self):
        """The first breach lowers standing at once, so equal timestamps exempt neither."""
        from tests.unit.core.test_v3_installed_repair import fixture
        verifier, state, operation, _, _ = fixture()
        one = dict(state["breaches"][0], record_facts=None)
        two = dict(one, breach_anchor="sha256:" + "7" * 64)
        cases = (
            # (standing, previous reduction) of each breach; the declared reduction is 0.25.
            (("80", "0.4"), ("48", "0"), False),
            (("80", "0.4"), ("48", "0.4"), True),
            (("80", "0"), ("60", "0.25"), True),
            (("80", "0"), ("60", "0"), False),
            (("80", "0"), ("80", "0"), False),
            (("80", "0"), ("80", "0.25"), True),
        )
        for first, second, accepted in cases:
            for breach, (standing, previous) in ((one, first), (two, second)):
                breach.update(standing_at_breach=standing, previous_delta=previous)
            for listed in ([one, two], [two, one]):
                state["breaches"] = listed
                evaluate = lambda: verifier.evaluate(actual_operation=operation, evaluated_at=1000, clock_healthy=True)
                with self.subTest(first=first, second=second, reversed=listed[0] is two):
                    if accepted:
                        evaluate()
                    else:
                        with self.assertRaisesRegex(ValidationError, "earlier breach"):
                            evaluate()

    def test_repeat_breach_keeps_a_reduction_raised_by_an_earlier_record(self):
        from tests.unit.core.test_v3_installed_repair import fixture
        verifier, state, operation, _, _ = fixture()
        # The first record, anchored at 950, raises its reduction from 0.25 to 0.4.
        state["breaches"][0]["record_facts"]["unrepaired_declared"] = True
        repeat = dict(state["breaches"][0], breach_anchor="sha256:" + "7" * 64, record_facts=None)
        state["breaches"].append(repeat)
        evaluate = lambda: verifier.evaluate(actual_operation=operation, evaluated_at=1000, clock_healthy=True)
        for breached_at, previous, accepted in ((960, "0.25", False), (960, "0.4", True), (940, "0.25", True)):
            repeat.update(breached_at=breached_at, previous_delta=previous)
            with self.subTest(breached_at=breached_at, previous=previous):
                if accepted:
                    evaluate()
                else:
                    with self.assertRaisesRegex(ValidationError, "earlier breach"):
                        evaluate()

    def test_geometry_profile_may_name_an_immutable_baseline(self):
        import rfc8785
        installed = self.installed()
        original = installed.geometry_profile
        for release, accepted in (("v3.0.0", True), ("unreleased-v3.0.0", True), ("main", False), ("v2.1.0", False),
                                  ("v3.0.0-draft", False), ("latest", False), ("", False)):
            installed.geometry_profile = lambda: dict(original(), release=release)
            with self.subTest(release=release):
                if accepted:
                    self.assertEqual(installed.evaluate().reason, "NATIVE_PREREQUISITES_VALID")
                else:
                    with self.assertRaisesRegex(ValidationError, "geometry profile"):
                        installed.evaluate()

    def test_live_soul_veto_is_reported_before_a_missing_adjudication(self):
        from tests.unit.core.test_v3_adjudication import fixture
        installed = self.installed()
        gate = lambda policy: replace(policy, adjudication_verifier=fixture(installed.operation, installed.deployment)["verifier"])
        self.assertEqual(installed.evaluate(change_policy=gate).reason, "ADJ_GATE_UNSATISFIED")
        installed.live_soul = "veto"
        result = installed.evaluate(change_policy=gate)
        self.assertEqual((result.reason, result.supervision), ("SOVEREIGNTY_CONSTRAINT", "silent_veto"))

    def test_an_agents_history_belongs_to_the_receiving_zone(self):
        from kinetic_trust_library.v3.installed_standing import InstalledStandingVerifier
        from kinetic_trust_library.v3.resilience_attestation import VerifiedResilienceHistory
        from unittest.mock import patch
        original = InstalledStandingVerifier.evaluate
        for zone, reason in (("zone:alpha", "NATIVE_PREREQUISITES_VALID"), ("zone:other", "SOFTWARE_CORE_BINDING")):
            installed = self.installed()

            def evaluate(verifier, *args, **kwargs):
                """A modeled history. ``live`` leaves the one at issuance alone."""
                standing = original(verifier, *args, **kwargs)
                if live:
                    history = object.__new__(VerifiedResilienceHistory)
                    object.__setattr__(history, "zone_id", zone)
                    object.__setattr__(standing, "agent_history", history)
                return standing
            live = True
            with self.subTest(zone=zone), patch.object(InstalledStandingVerifier, "evaluate", evaluate):
                if zone == "zone:other":
                    with self.assertRaisesRegex(ValidationError, "history"):
                        installed.claims()
                    issue = type(installed).issue

                    def issued(deployment, claims):
                        nonlocal live
                        result = issue(deployment, claims)
                        live = True
                        return result
                    live = False
                    with patch.object(type(installed), "issue", issued):
                        self.assertEqual(installed.evaluate().reason, reason)
                else:
                    self.assertEqual(installed.evaluate().reason, reason)

    def test_an_adjudication_belongs_to_the_current_topology(self):
        from tests.unit.core.test_v3_adjudication import fixture
        installed = self.installed()
        for epoch, reason in ((5, "NATIVE_PREREQUISITES_VALID"), (999, "ADJ_UNAVAILABLE")):
            gate = fixture(installed.operation, installed.deployment)
            gate["state"]["topology_epoch"] = gate["payload"]["topology_epoch"] = epoch
            installed.supervision_evidence = dict(adjudication_token=gate["sign"]())
            with self.subTest(epoch=epoch):
                result = installed.evaluate(change_policy=lambda policy: replace(policy, adjudication_verifier=gate["verifier"]))
                self.assertEqual((result.ambient.topology_epoch, result.reason), (5, reason))

    def test_live_soul_stop_is_reported_before_every_other_gate(self):
        """KTP-CORE 6.7: Soul is the first substantive gate after request binding."""
        import rfc8785
        from kinetic_trust_library.v3.threshold_assurance import InstalledThresholdPolicy
        from tests.unit.core import test_v3_adjudication, test_v3_installed_ambient, test_v3_installed_repair

        class Outage:
            def fail(self, *args, **kwargs):
                raise ConnectionError("fixture outage")
            resolve = verify = reproduce = fetch = fail

        def boundary(policy, source):
            return replace(policy, boundary_verifier=replace(policy.boundary_verifier, context_source=source))

        def denied(policy):
            original = policy.boundary_verifier.context_source

            class Denied:
                def resolve(self, **kwargs):
                    answer = original.resolve(**kwargs)
                    return replace(answer, state_bytes=rfc8785.dumps(
                        dict(json.loads(answer.state_bytes), subject_class="person")))
            return boundary(policy, Denied())

        def readiness(policy, **changes):
            return replace(policy, readiness_verifier=replace(policy.readiness_verifier, **changes))

        def gate(name, module, *scope):
            def install(policy):
                verifier = module.fixture(installed.operation, installed.deployment, *scope)[0]
                return replace(policy, **{name: replace(verifier, context_source=Outage())})
            return install

        def adjudication(policy):
            verifier = test_v3_adjudication.fixture(installed.operation, installed.deployment)["verifier"]
            return replace(policy, adjudication_verifier=replace(verifier, context_source=Outage()))

        cases = {
            "BOUNDARY_UNAVAILABLE": lambda p: boundary(p, Outage()),
            "BOUNDARY_SUBJECT": denied,
            "REPAIR_UNAVAILABLE": gate("repair_verifier", test_v3_installed_repair),
            "FEDERATION_UNAVAILABLE": lambda p: replace(p, federation_verifier=replace(
                p.federation_verifier, context_source=Outage())),
            "FEDERATION_POLICY_REQUIRED": lambda p: replace(p, federation_verifier=None),
            "AMBIENT_UNAVAILABLE": gate("ambient_verifier", test_v3_installed_ambient, 1000, "zone:alpha", None),
            "DG_CONTEXT": lambda p: replace(p, local_evaluated_at=1001),
            "DG_REPRODUCTION_UNAVAILABLE": lambda p: replace(p, local_geometry_verifier=replace(
                p.local_geometry_verifier, reproduction_adapter=Outage())),
            "READINESS_UNAVAILABLE": lambda p: readiness(p, readiness_verifier=replace(
                p.readiness_verifier.readiness_verifier, adapter=Outage())),
            "READINESS_THRESHOLD_UNVERIFIED": lambda p: readiness(
                p, threshold_policy=InstalledThresholdPolicy("threshold:a", ("a", "b", "c"), 2, Outage())),
            "ADJ_UNAVAILABLE": adjudication,
        }
        for masked, change in cases.items():
            installed = self.installed(federated=masked.startswith("FEDERATION"))
            for live, reason in (("clear", masked), ("veto", "SOVEREIGNTY_CONSTRAINT"),
                                 ("unanswered", "SOVEREIGNTY_UNDETERMINED")):
                installed.live_soul = live
                with self.subTest(gate=masked, soul=live):
                    result = installed.evaluate(change_policy=change)
                    self.assertEqual((result.reason, result.supervision, result.expires_at),
                                     (reason, "silent_veto", None))

    def test_live_soul_stop_is_reported_before_a_geometry_that_already_stops(self):
        installed = self.installed()
        installed.prior = "silent_veto"
        self.assertEqual(installed.evaluate().reason, "NATIVE_EVALUATION_RESTRICTED")
        installed.live_soul = "veto"
        self.assertEqual(installed.evaluate().reason, "SOVEREIGNTY_CONSTRAINT")

    def test_request_binding_still_precedes_the_live_soul_reading(self):
        installed = self.installed()
        installed.live_soul = "veto"
        consulted = []
        original = installed.core

        def core(*, live=False):
            consulted.append(live)
            return original(live=live)
        installed.core = core

        class Replayed:
            def reserve(self, **kwargs):
                return "RB_REPLAY"
        result = installed.evaluate(change_policy=lambda p: replace(p, association_verifier=replace(
            p.association_verifier, replay_adapter=Replayed())))
        self.assertEqual(result.reason, "RB_REPLAY")
        self.assertNotIn(True, consulted)
        installed.live_soul = None
        self.assertEqual(installed.evaluate().reason, "NATIVE_PREREQUISITES_VALID")
        self.assertEqual(consulted.count(True), 1, "one reading must serve the Soul gate and the later checks")

    def test_unusable_live_reading_does_not_replace_another_gate_reason(self):
        """Without an established Soul stop, a refused reading keeps its later place."""
        installed = self.installed()

        class Refused:
            def assess(self, operation_bytes, **kwargs):
                raise ValidationError("native Core boundary denied: BOUNDARY_SUBJECT")

        class Unavailable:
            def resolve(self, **kwargs):
                raise ConnectionError("fixture outage")
        refuse = lambda policy: replace(policy, software_source=Refused())
        both = lambda policy: replace(refuse(policy), boundary_verifier=replace(
            policy.boundary_verifier, context_source=Unavailable()))
        self.assertEqual(installed.evaluate(change_policy=refuse).reason, "SOFTWARE_CORE_BINDING")
        self.assertEqual(installed.evaluate(change_policy=both).reason, "BOUNDARY_UNAVAILABLE")

    def test_live_soul_stop_must_belong_to_this_evaluation(self):
        installed = self.installed()
        installed.live_soul = "veto"
        original = installed.core
        for name, value in (("operation_digest", "sha256:" + "0" * 64), ("deployment_digest", "sha256:" + "0" * 64),
                            ("evaluated_at", 999)):
            def core(*, live=False):
                values = original(live=live)
                if live:
                    object.__setattr__(values[0].soul_assessment, name, value)
                return values
            installed.core = core
            with self.subTest(field=name):
                self.assertEqual(installed.evaluate().reason, "SOFTWARE_CORE_BINDING")

    def test_valid_result_names_every_check_that_was_not_installed(self):
        installed = self.installed()
        result = installed.evaluate()
        self.assertEqual(result.reason, "NATIVE_PREREQUISITES_VALID")
        self.assertEqual(result.checks_not_installed, (
            "adjudication", "federation", "human_eligibility", "normative_demand", "supervision"))
        self.assertNotIn("federation", self.installed(federated=True).evaluate().checks_not_installed)

    def test_readiness_decision_bounds_the_result(self):
        installed = self.installed()
        for readiness_expires_at, expected in ((1007, 1006), (1003, 1003)):
            installed.readiness_expires_at = readiness_expires_at
            with self.subTest(readiness=readiness_expires_at):
                self.assertEqual(installed.evaluate().expires_at, expected)

    def test_source_outages_give_a_recorded_restrictive_result(self):
        from kinetic_trust_library.v3.threshold_assurance import InstalledThresholdPolicy
        installed = self.installed()

        class Outage:
            def __getattr__(self, name):
                if name.startswith("__"):
                    raise AttributeError(name)

                def fail(*args, **kwargs):
                    raise ConnectionError("fixture outage")
                return fail

        def association(policy, **changes):
            changed = replace(policy.association_verifier, **changes)
            return replace(policy, association_verifier=changed)

        def readiness(policy):
            inner = replace(policy.readiness_verifier.readiness_verifier, adapter=Outage())
            return replace(policy, readiness_verifier=replace(policy.readiness_verifier, readiness_verifier=inner))
        cases = {
            "RB_CONTEXT": lambda p: association(p, invocation_adapter=Outage()),
            "RB_REPLAY_STATE": lambda p: association(p, replay_adapter=Outage()),
            "READINESS_UNAVAILABLE": readiness,
            "DG_REPRODUCTION_UNAVAILABLE": lambda p: replace(p, local_geometry_verifier=replace(
                p.local_geometry_verifier, reproduction_adapter=Outage())),
            "BOUNDARY_UNAVAILABLE": lambda p: replace(p, boundary_verifier=replace(
                p.boundary_verifier, context_source=Outage())),
            "SOFTWARE_SOURCE_UNAVAILABLE": lambda p: replace(p, software_source=Outage()),
            "READINESS_THRESHOLD_UNVERIFIED": lambda p: replace(p, readiness_verifier=replace(
                p.readiness_verifier, threshold_policy=InstalledThresholdPolicy("threshold:a", ("a", "b", "c"), 2, Outage()))),
        }
        for reason, change in cases.items():
            with self.subTest(reason=reason), self.assertLogs("kinetic_trust_library.v3", "WARNING") as logged:
                result = installed.evaluate(change_policy=change)
                self.assertEqual(len(logged.records), 1)
                self.assertNotIn("fixture outage", logged.output[0])
                self.assertEqual((result.reason, result.supervision, result.expires_at), (reason, "silent_veto", None))

    def test_human_eligibility_outage_gives_a_recorded_restrictive_result(self):
        class Outage:
            def resolve(self, **kwargs):
                raise ConnectionError("fixture outage")
        installed = self.installed(requester="person:alice")
        installed.require_human_eligibility()
        installed.human = replace(installed.human, adapter=Outage())
        with self.assertLogs("kinetic_trust_library.v3", "WARNING"):
            result = installed.evaluate()
        self.assertEqual((result.reason, result.supervision), ("HUMAN_UNAVAILABLE", "silent_veto"))

    def test_optional_gate_outages_give_a_recorded_restrictive_result(self):
        from tests.unit.core import test_v3_adjudication, test_v3_installed_ambient, test_v3_installed_repair

        def fail(**kwargs):
            raise ConnectionError("fixture outage")
        outage = type("Outage", (), {"resolve": staticmethod(fail)})()

        def repair(installed):
            gate = test_v3_installed_repair.fixture(installed.operation, installed.deployment)[0]
            return dict(repair_verifier=replace(gate, context_source=outage))

        def ambient(installed):
            gate = test_v3_installed_ambient.fixture(installed.operation, installed.deployment, 1000, "zone:alpha", None)[0]
            return dict(ambient_verifier=replace(gate, context_source=outage))

        def federation(installed):
            return dict(federation_verifier=replace(installed.federation, context_source=outage))

        def adjudication(installed):
            gate = test_v3_adjudication.fixture(installed.operation, installed.deployment)["verifier"]
            return dict(adjudication_verifiers=(replace(gate, context_source=outage),))
        for reason, install in (("REPAIR_UNAVAILABLE", repair), ("AMBIENT_UNAVAILABLE", ambient),
                                ("FEDERATION_UNAVAILABLE", federation), ("ADJ_UNAVAILABLE", adjudication)):
            installed = self.installed(federated=install is federation)
            with self.subTest(reason=reason), self.assertLogs("kinetic_trust_library.v3", "WARNING") as logged:
                result = installed.evaluate(change_policy=lambda policy: replace(policy, **install(installed)))
                self.assertEqual(len(logged.records), 1)
                self.assertNotIn("fixture outage", logged.output[0])
                self.assertEqual((result.reason, result.supervision, result.expires_at), (reason, "silent_veto", None))

    def test_live_demand_is_compared_at_the_written_precision(self):
        """The request carries the rounded demand, so exact live demand still matches it."""
        installed = self.installed()
        installed.demand = Decimal("20.0000000000001234567")
        self.assertEqual(installed.evaluate().reason, "NATIVE_PREREQUISITES_VALID")
        installed.live_demand = Decimal("20.0000000000011234567")
        self.assertEqual(installed.evaluate().reason, "SOFTWARE_CORE_BINDING")

    def test_carrier_and_reservation_outages_leave_the_request_unbound(self):
        import rfc8785
        from kinetic_trust_library.v3.existing_association import InstalledExistingAssociationVerifier
        installed = self.installed()
        accepted = installed.evaluate().association

        class Outage:
            def fail(self, **kwargs):
                raise ConnectionError("fixture outage")
            resolve = verify = fail
        scope = dict(invocation_evidence=b"fixture-invocation", now=1000, clock_healthy=True)
        crossing = replace(accepted.verifier, crosses_trust_boundary=True, carrier_verifier=Outage())
        reservation = InstalledExistingAssociationVerifier(accepted.verifier, rfc8785.dumps(dict(
            id="reservation:a", version=1, zone="zone:alpha", formula="reserved-invocation-current-use-v1",
            registry="registry:current", maximum_recheck_seconds=2)), Outage())
        cases = {
            "RB_CARRIER": lambda: crossing.verify(accepted.canonical_request_bytes, accepted.canonical_association_bytes,
                                                  accepted.compact_proof, **scope),
            "RB_RESERVATION_UNAVAILABLE": lambda: reservation.verify(accepted, **scope),
        }
        for reason, verify in cases.items():
            with self.subTest(reason=reason), self.assertLogs("kinetic_trust_library.v3", "WARNING") as logged:
                self.assertEqual(verify().reason, reason)
                self.assertNotIn("fixture outage", logged.output[0])

    def test_key_source_outage_leaves_the_key_untrusted(self):
        import rfc8785
        installed = self.installed()
        issued = installed.issue()

        def unreachable(**kwargs):
            raise ConnectionError("fixture outage")
        verifier = replace(installed.proof_verifier(installed.core()[1].roots),
                           trusted_keys_bytes=rfc8785.dumps({}), key_source=unreachable)
        with self.assertLogs("kinetic_trust_library.v3", "WARNING"):
            result = verifier.verify(issued.compact, now=1000, clock_healthy=True)
        self.assertEqual((result.reason, result.authenticated_payload_bytes), ("TP_KEY_UNTRUSTED", None))

    def test_expired_proof_is_recognised_with_a_live_key_source(self):
        import rfc8785
        from kinetic_trust_library.v3.complete_proof_verifier import AuthenticatedProofKeys
        from tests.unit.core.test_v3_proof_expiry import fixture
        verifier, proof, operation, now, _ = fixture()
        static = verifier.proof_verifier

        def keys(*, issuer, zone, evaluated_at):
            return AuthenticatedProofKeys(issuer, zone, evaluated_at, static.trusted_keys_bytes, None)
        live = replace(verifier, proof_verifier=replace(static, trusted_keys_bytes=rfc8785.dumps({}), key_source=keys))
        result = live.evaluate(proof, actual_operation=operation, evaluated_at=now + 10, clock_healthy=True)
        self.assertTrue(result.expired)
        self.assertEqual(result.proof_expires_at, now + 10)


if __name__ == "__main__":
    unittest.main()
