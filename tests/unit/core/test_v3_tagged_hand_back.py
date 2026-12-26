"""Tagged hand-back scenarios at the Library boundary.

Channel activity, escrow, retry cadence, acknowledgment, recording and defect
routing belong to the deployment. Each modeled delivery snapshot is supplied
by the authenticated source, including attempts and recipient capacity.
"""
from hashlib import sha256
from importlib.util import find_spec
import json
from pathlib import Path
import unittest

from kinetic_trust_library.errors import ValidationError
from kinetic_trust_library.v3.demand_supplier import _digest
from kinetic_trust_library.v3.lease import project_lease
from tests.unit.core.test_v3_hand_back import fixture as hand_back
from tests.unit.core.test_v3_installed_management import fixture as management
from tests.unit.core.test_v3_lease import fixture as lease_facts
from tests.unit.core.test_v3_non_clearance import fixture as stop

RAW = (Path(__file__).parents[3] / "spec/proposals/hand-back-v1.json").read_bytes()
VECTORS = {item["id"]: item for item in json.loads(RAW)["vectors"]}


def evaluate(verifier, wire, op, now):
    import rfc8785
    return verifier.evaluate(rfc8785.dumps(wire), actual_operation=op, evaluated_at=now, clock_healthy=True)


@unittest.skipUnless(all(find_spec(n) for n in ("rfc8785", "jsonschema", "cryptography")), "install v3-proofs")
class TaggedHandBackTests(unittest.TestCase):
    def test_tagged_source(self):
        self.assertEqual(sha256(RAW).hexdigest(), "fbf844191d50fba69f8bd65a7ce12582ab4f4dfad70e236d6997c1e74f2ed1dd")

    def test_principal_veto_and_delivery_snapshots(self):
        # Each row specifies authenticated observations and an independent
        # expected state. Even acceptance at a live but saturated address parks.
        snapshots = {
            "HB-01-001": [(True, "available", 1, "delivered")],
            "HB-03-001": [(True, "available", 1, "delivered")],
            "HB-03-002": [(False, "available", i, "parked") for i in (1, 2)],
            "HB-03-003": [(False, "available", 0, "parked")],
            "HB-03-004": [(False, "available", 1, "parked")],
            "HB-16-001": [(True, "exhausted", 1, "parked")],
            "HB-16-002": [(True, "exhausted", 1, "parked")],
            "HB-16-003": [(True, "exhausted", i, "parked") for i in (1, 2, 3)],
            "HB-16-004": [(True, "exhausted", 1, "parked")],
            "HB-16-005": [(True, "exhausted", 1, "parked"), (True, "available", 2, "delivered")],
        }
        for case, history in snapshots.items():
            v, state, hb, wire, op, now, _ = stop()
            kind = "Exceeded" if case == "HB-03-001" else "Revoked"
            if kind == "Revoked":
                wire["reason"] = hb["reason"] = "revoked_by_principal"
                hb["stop_origin"] = "principal"
                state["lease"]["revoked"] = True
                state["adverse_stop"].update(kind=kind, reason=wire["reason"],
                    authority=dict(claimant=state["principal"], formation=None))
            if case == "HB-01-001":
                for item in (state, state["lease"], state["intent"], hb, hb["template"], hb["lease"]):
                    item["consequence_class"] = "Logistics"
                digest = _digest(hb["template"], "sha256")
                state["template_digest"] = state["lease"]["template_digest"] = hb["lease"]["template_digest"] = digest
                self.assertTrue(set(VECTORS[case]["expect"]["hand_back_fields_populated"]) <= wire.keys())
            for reachable, capacity, attempts, expected in history:
                with self.subTest(id=VECTORS[case]["id"], attempts=attempts):
                    hb["delivery"].update(channel_reachable=reachable, capacity=capacity, attempts=attempts,
                        accepted_at=now if reachable else None, receipt_ref=f"receipt:{attempts}" if reachable else None)
                    wire["delivery"].update(state=expected, attempts=attempts)
                    state["adverse_stop"]["hand_back_digest"] = _digest(wire, "sha256")
                    result = evaluate(v, dict(kind=kind, hand_back=wire), op, now)
                    self.assertTrue(result.valid, result.reason)
                    self.assertEqual(result.kind, kind)
                    self.assertFalse(result.action_permitted)
                    self.assertEqual(result.hand_back.delivery_state, expected)
                    self.assertEqual(result.hand_back.delivery_effort_required, expected == "parked")
                    if case == "HB-16-004":
                        wire["delivery"]["state"] = "delivered"
                        state["adverse_stop"]["hand_back_digest"] = _digest(wire, "sha256")
                        self.assertFalse(evaluate(v, dict(kind=kind, hand_back=wire), op, now).valid)

    def test_receipt_without_any_attempt_is_not_delivery(self):
        v, state, wire, op, _, now, _ = hand_back()
        state["delivery"].update(channel_reachable=True, accepted_at=now, receipt_ref="receipt:1")
        wire["delivery"]["state"] = "delivered"
        result = evaluate(v, wire, op, now)
        self.assertFalse(result.valid)
        self.assertTrue(result.protocol_error_record_required)
        self.assertTrue(result.defect_route_required)

    def test_hostile_wire(self):
        for case, vector in VECTORS.items():
            if not case.startswith("HB-15-"):
                continue
            with self.subTest(id=case, message=vector["given"]["wire_message"]):
                if case in ("HB-15-002", "HB-15-003"):
                    v, state, wire, op, _, now, _ = hand_back()
                    if case == "HB-15-002":
                        state["template"]["recipient"]["principal"] = "community:declined"
                        state["lease"]["template_digest"] = _digest(state["template"], "sha256")
                    else:
                        state["bundle"]["sections"] = []
                    result = evaluate(v, wire, op, now)
                    self.assertTrue(result.protocol_error_record_required)
                elif case == "HB-15-006":
                    f = management()
                    f["demote"]()
                    f["records"].clear()
                    result = f["v"].evaluate(actual_operation=f["op"], evaluated_at=f["now"], clock_healthy=True)
                    self.assertTrue(result.hand_back_required)
                    self.assertFalse(result.valid)
                    self.assertFalse(result.action_permitted)
                    continue
                elif case in ("HB-15-007", "HB-15-008"):
                    lease, intent, args = lease_facts()
                    intent["consequence_class"] = "Relational"
                    if case == "HB-15-007":
                        lease["consequence_class"] = args["actual_consequence_class"] = "Logistics"
                        with self.assertRaises(ValidationError):
                            project_lease(lease, intent, **args)
                    else:
                        lease["consequence_class"] = args["actual_consequence_class"] = "Relational"
                        args["mutates_relation"] = True
                        lease.update(kind="single-use", nonce="nonce:1", expires_at=None, consumed=True)
                        self.assertEqual(project_lease(lease, intent, **args).reason, "LEASE_CONSUMED")
                    continue
                else:
                    v, state, _, _, op, now, _ = stop()
                    wire = {
                        "HB-15-001": dict(kind="Revoked"),
                        "HB-15-004": dict(kind="Expired", reissue_path="admission:reissue", contest="review:any"),
                        "HB-15-005": dict(kind="Clear", lease=state["lease"], supervision="stable"),
                        "HB-15-009": dict(kind="Clear", lease=state["lease"], supervision="silent_veto"),
                    }[case]
                    if case == "HB-15-004":
                        state["adverse_stop"] = None
                        state["lease"]["expires_at"] = now
                    result = evaluate(v, wire, op, now)
                    self.assertIsNone(result.kind)
                self.assertFalse(result.valid)
                self.assertTrue(result.defect_route_required)
                self.assertFalse(result.action_permitted)
