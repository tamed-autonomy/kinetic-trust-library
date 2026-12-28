"""A live Soul veto is closed by the authority that owns it (hand-back 4.3)."""
import unittest
from importlib.util import find_spec
from kinetic_trust_library.errors import ValidationError

NOT_AN_EVALUATION = object()


@unittest.skipUnless(all(find_spec(name) for name in ("rfc8785", "jsonschema", "cryptography")), "install v3-proofs")
class SoulHandBackTests(unittest.TestCase):
    def clear(self, *, soul="clear", live_soul=None, declared_capacity=4, reason, origin, issued_at=None, authority="community:a",
              bindings=None, change_evaluation=None, stop_evaluation=None, omit_evaluation=False, other_operation=False,
              kind="Exceeded"):
        """Check one registered stop. Its originating evaluation is this one, unless the test says otherwise."""
        import rfc8785
        from kinetic_trust_library.v3.clearance import originating_evaluation
        from kinetic_trust_library.v3.demand_supplier import _digest
        from tests.unit.core._v3_clearance_fixture import BINDINGS, fixture, install_management
        from tests.unit.core._v3_hand_back_declaration import DECLARED
        from tests.unit.core._v3_native_fixture import NOW, NativeDeployment
        native = NativeDeployment(edit=lambda deployment: deployment.update(hand_back=DECLARED))
        native.soul, native.live_soul = soul, live_soul
        native.zone.change_ambient_profile(declared_capacity=declared_capacity)
        result = native.evaluate()
        operation = dict(native.operation, request_id="another-request") if other_operation else native.operation
        registry = fixture(native.policy, result, operation, native.deployment, NOW, BINDINGS if bindings is None else bindings)
        install_management(registry, operation, native.deployment, result, NOW)
        wire, stop = registry["wire"], registry["hand_back_state"]
        wire["reason"] = stop["reason"] = reason
        stop["stop_origin"] = origin
        if origin == "sovereign":
            stop["sovereign_authority"] = authority
        if issued_at is not None:
            wire["issued_at"] = stop["issued_at"] = issued_at
        route = registry["template_state"]["template"]["recourse"][origin]
        if type(route) is list:
            route = next(item for item in route if item["authority"] == authority)
        wire["recourse"] = {name: route[name] for name in ("kind", "ref")}
        registry["state"]["adverse_stop"] = dict(id="audit:stop", kind=kind, reason=reason, issued_at=wire["issued_at"],
                                                 hand_back_digest=_digest(wire, "sha256"))
        if kind == "Revoked":
            registry["state"]["adverse_stop"]["authority"] = dict(claimant=registry["state"]["principal"], formation=None)
        if not omit_evaluation:
            this = originating_evaluation(result, algorithm="sha256")
            stated = dict(this, **(change_evaluation or {})) if stop_evaluation is None else stop_evaluation
            registry["state"]["stop_evaluation"] = None if stated is NOT_AN_EVALUATION else stated
        registry["records"]["hand_back"] = rfc8785.dumps(wire)
        return result, registry["verifier"].evaluate(result, actual_operation=operation, evaluated_at=NOW, clock_healthy=True)

    def refused(self, expected, **changes):
        _, clearance = self.clear(**changes)
        self.assertEqual((clearance.valid, clearance.kind, clearance.reason), (False, None, expected))
        self.assertTrue(clearance.hand_back_required)

    def accepted(self, **changes):
        _, clearance = self.clear(**changes)
        self.assertEqual((clearance.valid, clearance.kind), (True, changes.get("kind", "Exceeded")))
        self.assertFalse(clearance.action_permitted)

    def test_a_live_veto_cannot_be_handed_back_as_a_contestable_policy_stop(self):
        result, clearance = self.clear(live_soul="veto", reason="policy_violation", origin="system")
        self.assertEqual(result.reason, "SOVEREIGNTY_CONSTRAINT")
        self.assertEqual((clearance.valid, clearance.reason), (False, "CLEARANCE_SOVEREIGN_STOP"))
        self.assertTrue(clearance.hand_back_required)
        self.assertFalse(clearance.action_permitted)

    def test_a_live_veto_closed_by_its_authority_is_accepted(self):
        result, clearance = self.clear(live_soul="veto", reason="exceeded_soul", origin="sovereign")
        self.assertEqual(result.reason, "SOVEREIGNTY_CONSTRAINT")
        self.assertEqual((clearance.valid, clearance.kind), (True, "Exceeded"))

    def test_an_unanswered_question_names_the_registry_not_a_contest(self):
        """hand-back 4.3: no answering authority could be determined, so none is offered."""
        for changes, reason in ((dict(live_soul="unanswered"), "SOVEREIGNTY_UNDETERMINED"), (dict(soul="unanswered"), "RB_GATE")):
            with self.subTest(**changes):
                result, clearance = self.clear(reason="policy_violation", origin="system", **changes)
                self.assertEqual(result.reason, reason)
                self.assertEqual((clearance.valid, clearance.reason), (False, "CLEARANCE_SOVEREIGN_STOP"))
                self.assertTrue(clearance.hand_back_required)
                _, clearance = self.clear(reason="exceeded_soul", origin="sovereign", **changes)
                self.assertEqual((clearance.valid, clearance.reason), (False, "CLEARANCE_SOVEREIGN_STOP"))
                _, clearance = self.clear(reason="policy_violation", origin="undetermined", **changes)
                self.assertEqual((clearance.valid, clearance.kind), (True, "Exceeded"))

    def test_a_veto_is_not_an_unanswered_question(self):
        _, clearance = self.clear(live_soul="veto", reason="policy_violation", origin="undetermined")
        self.assertEqual((clearance.valid, clearance.reason), (False, "CLEARANCE_SOVEREIGN_STOP"))

    def test_unknown_capacity_is_not_an_unanswered_question(self):
        """Its proof is undetermined too, but Soul was clear: this stop is the system's own."""
        result, clearance = self.clear(declared_capacity=None, reason="policy_violation", origin="system")
        self.assertEqual((result.reason, result.association.proof_reason), ("RB_GATE", "TP_UNDETERMINED"))
        self.assertEqual((clearance.valid, clearance.kind), (True, "Exceeded"))

    EARLIER = dict(proof_digest="sha256:" + "c" * 64, evaluated_at=999, soul_stop=None, soul_authorities=[])
    POLICY = dict(reason="policy_violation", origin="system")
    REVOKED = dict(kind="Revoked", reason="revoked_by_principal", origin="principal")

    def test_another_stop_keeps_its_own_recourse_even_in_the_same_second(self):
        for issued_at in ("1970-01-01T00:16:39Z", None):
            for origin, stop in ((self.EARLIER, self.POLICY), (NOT_AN_EVALUATION, self.REVOKED)):
                with self.subTest(issued_at=issued_at, origin=origin):
                    self.accepted(live_soul="veto", issued_at=issued_at, stop_evaluation=origin, **stop)

    def test_only_a_revocation_may_say_that_no_evaluation_issued_it(self):
        """hand-back 3: Exceeded is the result of an evaluation, Revoked the act of a principal."""
        for live_soul in ("veto", None):
            for issued_at in ("1970-01-01T00:16:39Z", None):
                with self.subTest(live_soul=live_soul, issued_at=issued_at):
                    self.refused("CLEARANCE_STOP_EVALUATION", live_soul=live_soul, issued_at=issued_at,
                                 stop_evaluation=NOT_AN_EVALUATION, **self.POLICY)

    def test_the_registry_cannot_deny_the_soul_claim_of_the_same_proof(self):
        """The proof carries its answer in every second, so an earlier stop over it had the same one."""
        earlier = dict(evaluated_at=999)
        authority = ["urn:ktp:authority:fixture"]
        for soul, wrong in (("veto", (None, [])), ("veto", ("undetermined", [])), ("veto", ("veto", ["urn:ktp:authority:other"])),
                            ("unanswered", (None, [])), ("unanswered", ("veto", authority))):
            with self.subTest(soul=soul, wrong=wrong):
                self.refused("CLEARANCE_STOP_EVALUATION", soul=soul, issued_at="1970-01-01T00:16:39Z",
                             change_evaluation=dict(earlier, soul_stop=wrong[0], soul_authorities=wrong[1]), **self.POLICY)
        self.accepted(soul="veto", issued_at="1970-01-01T00:16:39Z", change_evaluation=earlier, reason="exceeded_soul", origin="sovereign")
        self.accepted(soul="unanswered", issued_at="1970-01-01T00:16:39Z", change_evaluation=earlier,
                      reason="policy_violation", origin="undetermined")
        # A stop over another proof keeps its own recourse, whatever this one carries.
        for soul in ("veto", "unanswered"):
            for issued_at, evaluated_at in (("1970-01-01T00:16:39Z", 999), (None, 1000)):
                self.accepted(soul=soul, issued_at=issued_at, stop_evaluation=dict(self.EARLIER, evaluated_at=evaluated_at), **self.POLICY)
        # A clear claim settles nothing: the live answer may have differed a second ago.
        for live_soul in ("veto", None):
            self.accepted(live_soul=live_soul, issued_at="1970-01-01T00:16:39Z",
                          change_evaluation=dict(earlier, soul_stop=None, soul_authorities=[]), **self.POLICY)
            self.accepted(live_soul=live_soul, issued_at="1970-01-01T00:16:39Z", reason="exceeded_soul", origin="sovereign",
                          change_evaluation=dict(earlier, soul_stop="veto", soul_authorities=authority))

    def test_a_mislabelled_soul_stop_stays_refused_in_later_evaluations(self):
        veto = dict(self.EARLIER, soul_stop="veto", soul_authorities=["urn:ktp:authority:fixture"])
        for live_soul in ("veto", "unanswered", None):
            with self.subTest(live_soul=live_soul):
                self.refused("CLEARANCE_SOVEREIGN_STOP", live_soul=live_soul, issued_at="1970-01-01T00:16:39Z",
                             stop_evaluation=veto, **self.POLICY)
                self.accepted(live_soul=live_soul, issued_at="1970-01-01T00:16:39Z", stop_evaluation=veto,
                              reason="exceeded_soul", origin="sovereign")
        self.refused("CLEARANCE_SOVEREIGN_STOP", issued_at="1970-01-01T00:16:39Z",
                     stop_evaluation=dict(self.EARLIER, soul_stop="undetermined"), **self.POLICY)

    def test_a_stop_must_say_which_evaluation_issued_it(self):
        for live_soul in ("veto", None):
            for stop in (self.POLICY, self.REVOKED):
                with self.subTest(live_soul=live_soul, stop=stop):
                    self.refused("CLEARANCE_STOP_EVALUATION", live_soul=live_soul, omit_evaluation=True, **stop)
        for broken in ("yes", {}, dict(self.EARLIER, extra=1), dict(self.EARLIER, proof_digest="other"), dict(self.EARLIER, evaluated_at=True),
                       dict(self.EARLIER, evaluated_at=1001), dict(self.EARLIER, soul_stop="clear"), dict(self.EARLIER, soul_authorities=None),
                       dict(self.EARLIER, soul_authorities=["urn:a"]), dict(self.EARLIER, soul_stop="veto", soul_authorities=[1])):
            with self.subTest(broken=broken):
                self.refused("CLEARANCE_STOP_EVALUATION", stop_evaluation=broken, **self.POLICY)

    def test_the_registry_cannot_restate_what_this_evaluation_found(self):
        for changed in (dict(soul_stop=None, soul_authorities=[]), dict(soul_stop="undetermined", soul_authorities=[]),
                        dict(soul_authorities=["urn:ktp:authority:other"])):
            with self.subTest(changed=changed):
                self.refused("CLEARANCE_STOP_EVALUATION", live_soul="veto", change_evaluation=changed, **self.POLICY)

    def test_only_the_authority_that_vetoed_may_close_the_stop(self):
        closed = dict(live_soul="veto", reason="exceeded_soul", origin="sovereign")
        self.accepted(authority="community:a", **closed)
        self.refused("CLEARANCE_SOVEREIGN_STOP", authority="community:b", **closed)
        # An authority without a declared binding matches only its own name.
        self.refused("CLEARANCE_SOVEREIGN_STOP", authority="community:a", bindings={"urn:other": "community:a"}, **closed)
        # A veto that names nobody is closed by nobody.
        nobody = dict(self.EARLIER, soul_stop="veto")
        self.refused("CLEARANCE_SOVEREIGN_STOP", stop_evaluation=nobody, reason="exceeded_soul", origin="sovereign")

    def test_an_evaluation_without_a_veto_is_not_closed_by_a_sovereign(self):
        self.refused("CLEARANCE_SOVEREIGN_STOP", reason="exceeded_soul", origin="sovereign")

    def test_a_result_for_another_operation_decides_nothing(self):
        for live_soul in ("veto", None):
            with self.subTest(live_soul=live_soul):
                self.refused("CLEARANCE_NATIVE_BINDING", live_soul=live_soul, other_operation=True, **self.POLICY)

    def test_bindings_name_soul_authorities_and_registered_sovereigns(self):
        for broken in ({}, {"community a": "community:a"}, {"urn:other": ""}, {"urn:other": None}, ["urn:other"]):
            with self.subTest(broken=broken), self.assertRaises(ValidationError):
                self.clear(bindings=broken, **self.POLICY)

    def test_a_policy_stop_without_a_veto_is_unchanged(self):
        result, clearance = self.clear(reason="policy_violation", origin="system")
        self.assertEqual(result.reason, "NATIVE_PREREQUISITES_VALID")
        self.assertEqual((clearance.valid, clearance.kind), (True, "Exceeded"))


if __name__ == "__main__":
    unittest.main()
