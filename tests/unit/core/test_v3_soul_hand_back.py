"""A live Soul veto is closed by the authority that owns it (hand-back 4.3)."""
import unittest
from importlib.util import find_spec


@unittest.skipUnless(all(find_spec(name) for name in ("rfc8785", "jsonschema", "cryptography")), "install v3-proofs")
class SoulHandBackTests(unittest.TestCase):
    def clear(self, *, soul="clear", live_soul=None, reason, origin, issued_at=None):
        import rfc8785
        from kinetic_trust_library.v3.demand_supplier import _digest
        from tests.unit.core._v3_clearance_fixture import fixture, install_management
        from tests.unit.core._v3_hand_back_declaration import DECLARED
        from tests.unit.core._v3_native_fixture import NOW, NativeDeployment
        native = NativeDeployment(edit=lambda deployment: deployment.update(hand_back=DECLARED))
        native.soul, native.live_soul = soul, live_soul
        result = native.evaluate()
        registry = fixture(native.policy, result, native.operation, native.deployment, NOW)
        install_management(registry, native.operation, native.deployment, result, NOW)
        wire, stop = registry["wire"], registry["hand_back_state"]
        wire["reason"] = stop["reason"] = reason
        stop["stop_origin"] = origin
        if origin == "sovereign":
            stop["sovereign_authority"] = "community:a"
        if issued_at is not None:
            wire["issued_at"] = stop["issued_at"] = issued_at
        route = registry["template_state"]["template"]["recourse"][origin]
        route = route[0] if type(route) is list else route
        wire["recourse"] = {name: route[name] for name in ("kind", "ref")}
        registry["state"]["adverse_stop"] = dict(id="audit:stop", kind="Exceeded", reason=reason, issued_at=wire["issued_at"],
                                                 hand_back_digest=_digest(wire, "sha256"))
        registry["records"]["hand_back"] = rfc8785.dumps(wire)
        return result, registry["verifier"].evaluate(result, actual_operation=native.operation, evaluated_at=NOW, clock_healthy=True)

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

    def test_an_earlier_policy_stop_keeps_its_own_reason(self):
        # Registered one second before the veto, so it is a different stop.
        _, clearance = self.clear(live_soul="veto", reason="policy_violation", origin="system", issued_at="1970-01-01T00:16:39Z")
        self.assertEqual((clearance.valid, clearance.kind), (True, "Exceeded"))

    def test_a_policy_stop_without_a_veto_is_unchanged(self):
        result, clearance = self.clear(reason="policy_violation", origin="system")
        self.assertEqual(result.reason, "NATIVE_PREREQUISITES_VALID")
        self.assertEqual((clearance.valid, clearance.kind), (True, "Exceeded"))


if __name__ == "__main__":
    unittest.main()
