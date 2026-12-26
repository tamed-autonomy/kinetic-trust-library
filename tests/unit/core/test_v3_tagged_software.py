"""Tagged software contract replay with installed, independently supplied sources.

The request supplies the measured conditions and the already calibrated A/E pair.
The signed fixture and freshness-only stages live in test_v3_software_source_contract.
The signed native readiness harness drives the binding cases below.
"""
from dataclasses import replace
from hashlib import sha256
from importlib.util import find_spec
import json
from pathlib import Path
import unittest

from kinetic_trust_library.errors import ValidationError
from kinetic_trust_library.v3.demand_supplier import _digest
from kinetic_trust_library.v3.software_evidence import SoftwareInputError
from kinetic_trust_library.v3.software_restrictions import project_software_restrictions
from kinetic_trust_library.v3.supervision_rails import LEVELS
from kinetic_trust_library.v3.trust_proof_time import trust_proof_time_valid
from tests.unit.core._v3_software_fixture import evidence_fixture
from tests.unit.core.test_v3_software_decision_signature import fixture as signature_fixture

RAW = (Path(__file__).parents[3] / "spec/proposals/software-substrate-execution-v1.json").read_bytes()
CASES = {c["id"][:3]: c for c in json.loads(RAW)["vectors"]}
SIGNED = {"S06", "S09", "S10", "S11", "S13", "S14", "S21", "S48"}


def check_signed_cases(test, body, evaluate, lease):
    """Use fresh, correctly signed decisions with one changed fact at a time."""
    from copy import deepcopy
    original = deepcopy(body)
    for name in sorted(SIGNED):
        case = CASES[name]
        context = case["request"]["softwareContext"]
        facts = context["trustedFixtures"]
        with test.subTest(case=case["id"]):
            try:
                binding = body["request_binding"] = dict(original["request_binding"])
                if not facts["authorityClassMatches"]:
                    binding["authority_class"] = "class:other"
                elif not facts["profileMatches"]:
                    binding["execution_profile_digest"] = "sha256:" + "1"*64
                elif not facts["policyMatches"]:
                    binding["policy_digest"] = "sha256:" + "2"*64
                elif not facts["evidenceMatches"]:
                    body["evidence_digest"] = "sha256:" + "0"*64
                elif not facts["prerequisitesCurrent"]:
                    body["prerequisite_digests"].pop()
                elif not facts["epochCurrent"]:
                    body["consumption_epoch"] += 1
                elif not facts["ordinaryAuthorization"]:
                    lease["revoked"] = True
                else:
                    for ceiling in body["result"]["tightenedConstraints"]["ceilings"]:
                        ceiling["max"] = context["candidateEnvelope"]["ceilings"][ceiling["magnitude"]]
                body["request_digest"] = _digest(binding, "sha256")
                result = evaluate()
                test.assertEqual(result.conditional_consumption, case["expect"]["decision"] != "deny")
                test.assertIsNone(result.commit_conditions_bytes)
                if name == "S48":
                    test.assertEqual(result.reason, "SOFTWARE_CEILINGS_WIDENED")
            finally:
                lease["revoked"] = False
                body.clear()
                body.update(deepcopy(original))


def observations(request):
    import rfc8785
    c = request["softwareContext"]
    facts, conditions, candidate = c["trustedFixtures"], c["conditions"], c["candidateEnvelope"]
    now = c["nowMs"] // 1000
    f = evidence_fixture(now=now, repair_dependent=request["action"] in c.get("repairDependentClasses", []))
    p, s = f["profile"], f["state"]
    if not c.get("noveltyDomainDeclared", True):
        p["novelty_domains"].clear()
    if not facts["scaleMatches"]:
        p["scale"] = "urn:incomparable"
    p["allow_conservative_capacity"] = c.get("conservativeEstimateDeclared", True)
    s.update(requested_magnitudes=c["magnitudes"], existing_ceilings=c["existingCeilings"],
             existing_supervision=c["existingSupervision"])
    for field in ("capacityKnown", "environmentalCapacity", "autonomyDemand"):
        s["assessment"][field] = candidate[field]
    values = dict(resource_pressure=conditions["resourcePressure"], control_latency=conditions["controlLatencyMs"],
                  repair_path=conditions["repairPathVerified"], supervision_availability=conditions["supervisionAvailable"])
    for d, record in zip(p["sources"], f["records"], strict=True):
        kind = record["kind"]
        d["max_age_seconds"] = record["max_age_seconds"] = c["maxAgeMs"] // 1000
        record["observed_at"] = c["observedAtMs"] // 1000
        if kind == "operation_assessment":
            record["value"] = dict(novelty_domain="domain:validated-operation",
                **{k: conditions[k] for k in ("irreversibility", "novelty") if k in conditions})
        elif kind == "invalidation":
            if facts["revoked"]:
                record["value"]["status"] = "revoked"
            if not facts.get("invalidationCurrentStatusAvailable", True):
                record["value"]["status"] = "unavailable"
        else:
            record["value"] = values[kind]
        if kind == "supervision_availability" and not record["value"]:
            record["available_supervision_levels"] = []
    if facts["unresolvedRestriction"]:
        s["restriction_history"].append(dict(kind="impose", anchor="hold:1", sequence=1,
            occurred_at=now-1, authority=p["restriction_authority"], cause_anchor="cause:1"))
    if not facts["sourceHealthy"]:
        f["heads"]["resource_pressure"]["status"] = "unhealthy"
    s["profile_digest"] = _digest(p, "sha256")
    f["refresh"]()
    if not facts["sourceAuthenticated"]:
        f["originals"][0] = b"unauthenticated replacement"
    if not facts["sequenceCurrent"]:
        f["records"][0]["sequence"] -= 1
    if not facts["restrictionContinuity"]:
        s["continuity_checkpoint"]["anchor"] = ""
    verifier = replace(f["v"], profile_bytes=rfc8785.dumps(p))
    return verifier.evaluate(actual_operation=f["op"], evaluated_at=now, clock_healthy=facts["trustedTime"])


def project(request):
    c = request["softwareContext"]
    now = c["nowMs"] // 1000
    try:
        evidence = observations(request)
    except SoftwareInputError as exc:
        return dict(decision="deny", undefinedRecorded=bool(exc.undefined_classes), rejected=exc.undefined_classes)
    except ValidationError as exc:
        facts = c["trustedFixtures"]
        if ((not facts["scaleMatches"] and "comparable scale" in str(exc))
                or (not facts["restrictionContinuity"] and "continuity checkpoint" in str(exc))):
            return dict(decision="deny")
        raise
    if not evidence.valid:
        return dict(decision="deny", undefinedRecorded=bool(evidence.undefined_classes))
    proof = dict(iat=c["proofIssuedAtMs"] // 1000, exp=c["proofExpiresAtMs"] // 1000)
    if not trust_proof_time_valid(proof, now=now, clock_healthy=True, key_not_before=0, key_not_after=1000):
        return dict(decision="deny")
    verifier, _, _, body, sign = signature_fixture()
    body.update(evaluated_at=proof["iat"], expires_at=c["decisionExpiresAtMs"] // 1000)
    raw = sign()
    if not verifier.verify(raw, now=now, clock_healthy=True).verified:
        if not verifier.verify(raw, now=now-1, clock_healthy=True).verified:
            raise AssertionError("decision was already invalid before expiry")
        return dict(decision="deny", decisionUnexpired=False, observationFresh=True)
    envelope = c["candidateEnvelope"]
    assessment = json.loads(evidence.assessment_bytes)
    projection = project_software_restrictions(requested=c["magnitudes"], candidate_ceilings=envelope["ceilings"],
        prior_ceilings=c["existingCeilings"], candidate_supervision=envelope["supervision"],
        prior_supervision=c["existingSupervision"], demand=assessment["autonomyDemand"],
        capacity=assessment["environmentalCapacity"], capacity_known=assessment["capacityKnown"],
        repair_path_verified=evidence.repair_path_verified, supervision_available=evidence.supervision_available,
        repair_dependent=evidence.repair_dependent, available_supervision_levels=evidence.available_supervision_levels)
    if not projection.conditional_candidate or any(c["magnitudes"][k] > n for k, n in projection.ceilings):
        decision = "deny"
    elif projection.supervision in ("assisted", "regulated"):
        decision = "escalate"
    else:
        decision = "allow"
    return dict(decision=decision, supervision=projection.supervision, ceilings=dict(projection.ceilings),
                assessment=assessment, action_permitted=projection.action_permitted)


@unittest.skipUnless(all(find_spec(n) for n in ("cryptography", "rfc8785", "jsonschema")), "install v3-proofs")
class TaggedSoftwareTests(unittest.TestCase):
    def test_software_projections(self):
        self.assertEqual(sha256(RAW).hexdigest(), "99e33b4a50ffa5c350c13b41c4042211a03fa992107471d4c0925196f2f344b1")
        self.assertEqual(set(CASES), {f"S{i:02}" for i in range(1,57)})
        order = ("allow", "escalate", "deny")
        rejected = {case: kind for kind, cases in {
            "resource_pressure": ("S15", "S17", "S43"), "clock": ("S18",),
            "requested_magnitudes": ("S30", "S31", "S32", "S46", "S47"),
            "operation_assessment": ("S44", "S45", "S54"), "control_latency": ("S55", "S56"),
        }.items() for case in cases}
        results = {}
        for name, case in CASES.items():
            if name in SIGNED or case.get("stage") in ("signature_binding", "observation_freshness"):
                continue
            with self.subTest(case=case["id"]):
                outcome = project(case["request"])
                if name in rejected:
                    self.assertEqual(outcome["rejected"], (rejected[name],))
                else:
                    self.assertNotIn("rejected", outcome)
                results[case["id"]] = outcome
                expected = case["expect"]
                for key in ("decision", "supervision", "observationFresh", "decisionUnexpired", "undefinedRecorded"):
                    if key in expected:
                        self.assertEqual(outcome[key], expected[key])
                for key, limit in expected.get("tightenedAtMost", {}).items():
                    self.assertLessEqual(outcome["ceilings"][key], limit)
                if "assessment" in outcome:
                    self.assertFalse(outcome["action_permitted"])
                if expected.get("identicalResultRequired"):
                    for _ in range(expected["repeatCount"] - 1):
                        self.assertEqual(project(case["request"]), outcome)
                if "compareTo" in expected:
                    base = results[expected["compareTo"]]
                    self.assertGreaterEqual(order.index(outcome["decision"]), order.index(base["decision"]))
                    if "supervisionAtLeast" in expected:
                        self.assertGreaterEqual(LEVELS.index(outcome["supervision"]), LEVELS.index(expected["supervisionAtLeast"]))
                    if expected.get("autonomyDemandNotLessThanCompared"):
                        self.assertGreaterEqual(outcome["assessment"]["autonomyDemand"], base["assessment"]["autonomyDemand"])
                    if expected.get("environmentalCapacityNotGreaterThanCompared"):
                        self.assertLessEqual(outcome["assessment"]["environmentalCapacity"], base["assessment"]["environmentalCapacity"])
        self.assertEqual(len(results), 40)
