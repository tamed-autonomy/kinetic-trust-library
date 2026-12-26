"""Library portions of H01–H13. Registry truth and human review are modeled."""

from copy import deepcopy
from dataclasses import replace
import hashlib
from importlib.resources import files
from importlib.util import find_spec
import json
from pathlib import Path
import unittest

from kinetic_trust_library.errors import ValidationError
from kinetic_trust_library.v3.human_eligibility import (
    AuthenticatedHumanContext, HumanContextUnavailable, InstalledHumanEligibilityVerifier,
)
from tests.unit.core._v3_human_fixture import human_fixture
from tests.unit.core.test_v3_human_capacity import fixture as capacity_fixture

SPEC = Path(__file__).parents[3] / "spec/proposals"
SUITE = (SPEC / "human-privacy-lifecycle-v1.json").read_bytes()
SCHEMAS = {
    "human-eligibility-profile": "fdadbfc9ad98dab520ce24e5f0949537e470e6d692d8bdbb7f4a1e70ab84c2ea",
    "human-eligibility-decision": "553641aef99be91b4a8f4af506c092369a62c93060373c3403f8d88f92d79786",
    "privacy-erasure-receipt": "fc860bcb5d5a4b9b411b398336629184ec733a657328181a8d9d64230af0d878",
    "privacy-evidence-envelope": "c4a5e46251386197a9a22da0bb3e0b5e20559f5a5c52692bd592dfccc8fb5263",
}


class Registry:
    """An independently supplied test snapshot. Only explicit activation changes active maps."""

    def __init__(self, level, *, delegated=False, operation=None, zone="zone:alpha"):
        self.level = level
        self.zone = zone
        self.op = operation or dict(subject="person:alice", actor="agent:rollback" if delegated else "person:alice",
            operation="action:rollback", resource="database:A", parameters={"snapshot": 3},
            audience="service:recovery", request_id="request:1", replay_domain="domain:recovery")
        f = human_fixture(self.op, zone=zone, level=level)
        self.profile = f["profile"]
        self.request = f["request"]
        self.context = f["context"]
        self.claims = f["claims"]
        self.available = True
        self.deployment = json.loads((SPEC / "demand-supplier-rfc-242.json").read_bytes())["deployment_profile"]
        self.deployment["boundary"].update(resources=[self.op["resource"]], entitled_subjects=["person", "guarantor"])
        self.deployment["standing_policy"]["digest"] = self.digest({"fixture": "readiness"})
        self.install()

    def digest(self, value):
        import rfc8785
        algorithm = "sha384" if self.level == 3 else "sha256"
        return algorithm + ":" + hashlib.new(algorithm, rfc8785.dumps(value)).hexdigest()

    def install(self):
        import rfc8785
        self.request["profile_digest"] = self.context["profile_digest"] = self.digest(self.profile)
        self.deployment["human_policy"] = dict(mode="operation-eligibility-v1",
            profile_id=self.profile["profile_id"], version=self.profile["version"], digest=self.digest(self.profile))
        self.verifier = InstalledHumanEligibilityVerifier(rfc8785.dumps(self.deployment), rfc8785.dumps(self.profile),
            self, self.level, self.zone, "service-recovery")

    def resolve(self, **kwargs):
        import rfc8785
        if not self.available:
            raise HumanContextUnavailable()
        return AuthenticatedHumanContext(rfc8785.dumps(self.request), rfc8785.dumps(self.context),
                                         b"modeled authenticated registry and session")

    def activate(self, kind, record):
        key = kind.removesuffix("s") + "_id"
        self.context["active_" + kind][record[key]] = self.digest(record)
        self.context["state_epoch"] += 1

    def evaluate(self, raw=None, now=1000):
        import rfc8785
        return self.verifier.evaluate(rfc8785.dumps(self.claims) if raw is None else raw,
                                      actual_operation=self.op, evaluated_at=now, clock_healthy=True)


@unittest.skipUnless(all(find_spec(n) for n in ("rfc8785", "jsonschema", "cryptography")), "install v3-proofs")
class TaggedHumanEligibilityTests(unittest.TestCase):
    def test_tagged_resources(self):
        self.assertEqual(hashlib.sha256(SUITE).hexdigest(), "a6e9128061bdee9ffd5da0f773ee0ff477e1634fc464b0617e8b02f4aba7d2db")
        for name, expected in SCHEMAS.items():
            raw = files("kinetic_trust_library.v3").joinpath("schemas", name + ".json").read_bytes()
            self.assertEqual(hashlib.sha256(raw).hexdigest(), expected, name)

    def test_tagged_human_scenarios(self):
        # These vectors specify outcomes in prose, not input records.
        cases = [v["id"] for v in json.loads(SUITE)["vectors"] if v["id"].startswith("H")]
        self.assertEqual([case[:3] for case in cases], [f"H{i:02}" for i in range(1, 14)])
        for case in cases:
            for level in (1, 2, 3):
                with self.subTest(case=case, level=level):
                    getattr(self, case.replace("-", "_"))(level)

    def decision(self, f, eligible, **kw):
        result = f.evaluate(**kw)
        self.assertEqual(result.reason, "HUMAN_ELIGIBLE" if eligible else "HUMAN_INELIGIBLE")
        body = json.loads(result.decision_body_bytes)
        self.assertEqual(body["state_digest"], f.digest(f.context))
        self.assertEqual(body["request_digest"], f.digest(f.request))
        self.assertEqual(body["profile_digest"], f.digest(f.profile))
        self.assertEqual(body["state_epoch"], f.context["state_epoch"])
        self.assertFalse({"allow", "signature", "tier", "e_base", "capacity"} & body.keys())
        if not eligible:
            self.assertEqual(result.expires_at, result.checked_at)
        return body

    def H01_principal_type(self, level):
        f = Registry(level, delegated=True)
        self.assertEqual(self.decision(f, True)["actor_type"], "agent")
        f.claims["delegations"].clear()
        self.assertIn("delegation_unavailable", self.decision(f, False)["reason_codes"])
        f.request["actor_type"] = "human"
        self.assertEqual(f.evaluate().reason, "HUMAN_INVALID")
        del f.request["actor_type"]
        f.request["actor_id"] = f.op["subject"]
        self.assertEqual(f.evaluate().reason, "HUMAN_INVALID")

    def H02_no_score_migration(self, level):
        f = Registry(level)
        f.claims["evidence"].clear()
        self.decision(f, False)
        for name in ("person_score", "tenure", "seniority"):
            f.claims[name] = 100
            self.assertEqual(f.evaluate().reason, "HUMAN_INVALID")
            del f.claims[name]

    def H03_alice_correction(self, level):
        f = Registry(level)
        cert = f.claims["evidence"][0]
        wrong = dict(cert, principal_id="person:bob", expires_at=999)
        f.claims["evidence"][0] = wrong
        f.activate("evidence", wrong)
        denied = self.decision(f, False)
        failure = next(r for r in denied["requirement_results"] if r["result"] == "unavailable")
        self.assertEqual(set(failure["reason_codes"]), {"identity_mismatch", "expired"})
        self.assertEqual(failure["considered_refs"][0]["digest"], f.digest(wrong))
        self.assertNotIn(f.digest(wrong), [r["digest"] for r in denied["evidence_refs"]])
        fixed = dict(cert, version=cert["version"] + 1)
        f.claims["evidence"][0] = fixed
        self.decision(f, False)
        f.activate("evidence", fixed)
        corrected = self.decision(f, True)
        self.assertGreater(corrected["state_epoch"], denied["state_epoch"])
        self.assertIn(f.digest(fixed), [r["digest"] for r in corrected["evidence_refs"]])

    def H04_correction_propagation(self, level):
        f = Registry(level)
        old = self.decision(f, True)
        cert = f.claims["evidence"][0]
        f.activate("evidence", dict(cert, version=3, principal_id="person:bob"))
        fresh = self.decision(f, False)
        self.assertNotEqual(old["state_digest"], fresh["state_digest"])
        self.assertNotIn(f.digest(cert), [r["digest"] for r in fresh["evidence_refs"]])

    def H05_review_access(self, level):
        f = Registry(level)
        f.claims["evidence"].pop()
        denial = self.decision(f, False)
        self.assertEqual(denial["review_route_id"], f.profile["review_route_id"])
        self.assertIn(["no_evidence"], [r["reason_codes"] for r in denial["requirement_results"]])

    def H06_safety_persists(self, level):
        # Model the approved capacity measurement separately for the exact operation.
        f = Registry(level)
        self.decision(f, True)
        verifier, state, actual, soul, _ = capacity_fixture(
            deployment=f.deployment, operation=f.op, zone=f.zone,
            algorithm="sha384" if level == 3 else "sha256")
        state["measurement"].update(demand=60, capacity=50)
        measured = verifier.evaluate(actual_operation=actual, soul=soul, evaluated_at=1000, clock_healthy=True)
        self.assertEqual(measured.operation_bytes, f.evaluate().operation_bytes)
        self.assertEqual(measured.reason, "HUMAN_CAPACITY_VETO")
        self.assertFalse(measured.action_permitted)
        with self.assertRaises(ValidationError):
            verifier.evaluate(actual_operation=dict(actual, parameters={"revised": True}),
                              soul=soul, evaluated_at=1000, clock_healthy=True)

    def H07_operation_isolation(self, level):
        recovery = Registry(level)
        read = Registry(level, operation=dict(recovery.op, operation="action:read", request_id="request:2"))
        # Use the same active registry snapshot for both operations.
        read.context = recovery.context
        for evidence in recovery.claims["evidence"]:
            evidence["expires_at"] = 1000
            recovery.activate("evidence", evidence)
        for requirement, evidence in zip(read.profile["operations"][0]["requirements"],
                                         read.claims["evidence"], strict=True):
            requirement["requirement_id"] = "read-" + requirement["requirement_id"]
            requirement["assessment_spec_digest"] = read.digest(requirement["requirement_id"])
            evidence.update(evidence_id="read-" + evidence["evidence_id"],
                            requirement_id=requirement["requirement_id"],
                            assessment_spec_digest=requirement["assessment_spec_digest"])
            read.activate("evidence", evidence)
        grant = read.claims["grants"][0]
        grant["grant_id"] = "read-grant"
        read.activate("grants", grant)
        operations = [recovery.profile["operations"][0], read.profile["operations"][0]]
        for f in (recovery, read):
            f.profile["operations"] = operations
            f.install()
        self.assertEqual(read.verifier.human_profile_bytes, recovery.verifier.human_profile_bytes)
        self.decision(recovery, False)
        self.decision(read, True)
        read.claims = recovery.claims
        self.decision(read, False)

    def H08_direct_delegation(self, level):
        f = Registry(level, delegated=True)
        original = f.claims["delegations"][0]
        self.assertTrue(self.decision(f, True)["delegation_refs"])
        for patch in (dict(operation_id="action:execute"), dict(scope=dict(original["scope"], resource_id="database:B")),
                      dict(scope=dict(original["scope"], purpose_id="other")), dict(expires_at=1201),
                      dict(valid_from=849), dict(delegate_id="agent:other")):
            record = dict(original, **patch)
            f.claims["delegations"][0] = record
            f.activate("delegations", record)
            self.assertIn("delegation_unavailable", self.decision(f, False)["reason_codes"])
        f.claims["delegations"][0] = original
        f.activate("delegations", original)
        grant = f.claims["grants"][0]
        grant["version"] += 1
        f.activate("grants", grant)
        self.decision(f, False)

    def H09_proof_adapter(self, level):
        f = Registry(level)
        unsigned = f.evaluate()
        self.assertEqual(unsigned.reason, "HUMAN_ELIGIBLE")
        import rfc8785
        from kinetic_trust_library import InstalledProofVerifier, native_schema_bundle

        context = dict(issuer="urn:oracle:fixture", audience=f.op["audience"], zone=f.zone,
                       subject=f.op["actor"], subject_kind="person", required_ceilings={}, ring_depth=0)
        verifier = InstalledProofVerifier(native_schema_bundle(), b"{}", rfc8785.dumps(context),
                                          ("ES384",), lambda *_: self.fail("unsigned body reached root checks"))
        rejected = verifier.verify(unsigned.decision_body_bytes.decode(), now=1000, clock_healthy=True)
        self.assertEqual(rejected.reason, "TP_FORMAT")
        self.assertEqual(f.evaluate(raw=unsigned.decision_body_bytes).reason, "HUMAN_INVALID")
        for name in ("generation", "model", "e_base", "tier"):
            f.claims[name] = 7
            self.assertEqual(f.evaluate().reason, "HUMAN_INVALID")
            del f.claims[name]

    def H10_session_freshness(self, level):
        f = Registry(level)
        cert = f.claims["evidence"][0]
        cert["expires_at"] = 1003
        f.activate("evidence", cert)
        self.assertEqual(self.decision(f, True)["expires_at"], 1003)
        f.context["checked_at"] = 1003
        self.decision(f, False, now=1003)
        cert.update(version=3, issued_at=1003, expires_at=1201)
        f.activate("evidence", cert)
        denied = self.decision(f, False, now=1003)
        self.assertIn(["freshness_invalid"], [r["reason_codes"] for r in denied["requirement_results"]])

    def H11_qualified_result(self, level):
        f = Registry(level)
        cert = f.claims["evidence"][0]
        for outcome in ("unsatisfied", "undetermined"):
            cert["outcome"] = outcome
            f.activate("evidence", cert)
            denied = self.decision(f, False)
            self.assertIn([outcome], [r["reason_codes"] for r in denied["requirement_results"]])
            self.assertNotIn(f.digest(cert), [r["digest"] for r in denied["evidence_refs"]])

    def H12_policy_floor(self, level):
        import rfc8785
        f = Registry(level)
        f.context["minimum_profile_version"] = 3
        self.assertEqual(f.evaluate().reason, "HUMAN_INVALID")
        f.context["minimum_profile_version"] = 2
        f.context["active_evidence"].clear()
        self.decision(f, False)
        f.context["checked_at"] = 999
        self.assertEqual(f.evaluate().reason, "HUMAN_UNAVAILABLE")
        f.available = False
        self.assertEqual(f.evaluate().reason, "HUMAN_UNAVAILABLE")
        wrong = deepcopy(f.deployment)
        wrong["standing_policy"]["digest"] = ("sha256:" + "0"*64 if level == 3 else "sha384:" + "0"*96)
        for invalid in ({"human_policy": f.deployment["human_policy"]}, wrong):
            with self.assertRaises(ValidationError):
                replace(f.verifier, deployment_profile_bytes=rfc8785.dumps(invalid))

    def H13_rule_legitimacy(self, level):
        f = Registry(level)
        f.claims["grants"].clear()
        denied = self.decision(f, False)
        self.assertEqual(denied["review_route_id"], f.profile["review_route_id"])
        self.assertEqual(denied["profile_digest"], f.digest(f.profile))
        f.claims["override"] = f.profile["governance_authority_id"]
        self.assertEqual(f.evaluate().reason, "HUMAN_INVALID")
