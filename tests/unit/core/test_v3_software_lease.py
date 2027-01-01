"""What the lease of a request adds to the check of its software decision."""
from dataclasses import replace
from importlib.util import find_spec
import json
import unittest


@unittest.skipUnless(all(find_spec(n) for n in ("rfc8785", "jsonschema", "cryptography")), "install v3-proofs")
class LeasedSoftwareDecisionTests(unittest.TestCase):
    def setUp(self):
        from tests.unit.core._v3_software_consumption_checks import leased_request
        # The proof, the readiness decision and the evidence are from second 1000. All is used one second later.
        self.request = leased_request(delay=1)
        self.lease = self.request.cf["state"]["lease"]
        self.show_lease()

    def show_lease(self):
        """Let the evidence show the lease and the intent as the registry has them."""
        import rfc8785
        self.request.f["prerequisites"][:] = [
            replace(one, projection_bytes=rfc8785.dumps(self.request.cf["state"][one.kind]))
            for one in self.request.f["prerequisites"]]

    def assertReason(self, reason):
        use = self.request.use()
        self.assertEqual((use.reason, use.conditional_consumption), (reason, reason == "SOFTWARE_CONDITIONAL_CONSUMPTION"))
        return use

    def test_a_leased_request_may_go_on(self):
        use = self.assertReason("SOFTWARE_CONDITIONAL_CONSUMPTION")
        conditions = json.loads(use.commit_conditions_bytes)
        self.assertEqual(conditions["clearance_state"]["lease"], self.lease)
        self.assertEqual(conditions["live_reading"], json.loads(self.request.result.live_reading_bytes))

    def test_a_decision_is_not_older_than_its_lease(self):
        self.request.body["evaluated_at"] = 1000
        self.assertReason("SOFTWARE_CONDITIONAL_CONSUMPTION")
        self.lease["issued_at"] = 1001
        self.request.cf["state"]["intent"].update(issued_at=1000, expires_at=1002)
        self.show_lease()
        self.assertReason("SOFTWARE_EVALUATION_PRECEDES_INPUTS")
        self.request.body["evaluated_at"] = 1001
        self.assertReason("SOFTWARE_CONDITIONAL_CONSUMPTION")

    def test_a_decision_does_not_outlive_its_lease(self):
        self.lease["expires_at"] = 1004
        self.show_lease()
        self.request.body["expires_at"] = 1005
        self.assertReason("SOFTWARE_VALIDITY_WIDENED")
        self.request.body["expires_at"] = 1004
        self.assertReason("SOFTWARE_CONDITIONAL_CONSUMPTION")

    def test_the_evidence_shows_this_lease_and_this_intent(self):
        import rfc8785
        originals = self.request.f["prerequisites"]
        for place, kind in enumerate(("lease", "intent")):
            with self.subTest(other=kind):
                right = originals[place]
                other = dict(json.loads(right.projection_bytes), grant_epoch=6)
                originals[place] = replace(right, projection_bytes=rfc8785.dumps(other))
                self.assertReason("SOFTWARE_PREREQUISITES_INVALID")
                originals[place] = right

    def test_lease_and_decision_are_about_one_class_of_action(self):
        import rfc8785
        from kinetic_trust_library.v3.demand_supplier import _digest
        request, profile = self.request, self.request.f["profile"]
        profile["authority_classes"] = dict.fromkeys(profile["authority_classes"], "Logistics")
        request.f["state"]["profile_digest"] = _digest(profile, "sha256")
        request.v = replace(
            request.v, evidence_verifier=replace(request.v.evidence_verifier, profile_bytes=rfc8785.dumps(profile)),
            profile_bytes=rfc8785.dumps(dict(request.p, evidence_profile_digest=_digest(profile, "sha256"))))
        use = request.v.evaluate(request.sign(), request.result, **request.facts)
        self.assertEqual(use.reason, "SOFTWARE_CURRENT_BINDING_INVALID")


if __name__ == "__main__":
    unittest.main()
