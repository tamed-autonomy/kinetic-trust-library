"""Tagged common semantic cases shared by all three Library assurance levels."""

from copy import deepcopy
from decimal import Decimal
from importlib.util import find_spec
import json
from pathlib import Path
import unittest


from kinetic_trust_library import InstalledProofVerifier, ValidationError, native_schema_bundle
from kinetic_trust_library.v3.base_trust import calculate_native_base_trust
from kinetic_trust_library.v3.core_projection import project_native_core
from kinetic_trust_library.v3.deployment_declaration import validate_deployment_declaration
from kinetic_trust_library.v3.evidence_state import assess_required_factor
from kinetic_trust_library.v3.native_envelope import project_comparable_envelope
from kinetic_trust_library.v3.native_evaluation import _preserves_core_constraints
from kinetic_trust_library.v3.soul import SoulQueryState, assess_soul_queries
from kinetic_trust_library.v3.trust_tier import classify_trust_tier
from tests.unit.core.test_v3_tagged_capacity_gate import check_capacity_vectors


_SPEC = Path(__file__).parents[3] / "spec/proposals"
_FACTORS = (
    "evidence_density", "trust_trend", "adversarial_pressure",
    "update_resistance", "attestation_coverage",
)


@unittest.skipUnless(all(find_spec(name) for name in ("rfc8785", "jsonschema", "cryptography")), "install v3-proofs")
class TaggedCommonCoreTests(unittest.TestCase):
    def test_tagged_contract_at_every_level(self):
        suite = json.loads((_SPEC / "core-levels-v1.json").read_text(), parse_float=Decimal)
        source = json.loads((_SPEC / "demand-supplier-v1.json").read_text())
        proof_vectors = json.loads((_SPEC / "trust-proof-v3.json").read_text())
        for level in suite["levels"]:
            for vector in suite["vectors"]:
                given = vector["given"]
                expected = vector["expect_by_level"][level]
                with self.subTest(level=level, case=vector["id"]):
                    if given.get("suite") == "capacity-gate-v1":
                        check_capacity_vectors(self, given["case"], expected)
                    else:
                        self.check_case(vector["id"], given, expected, source, proof_vectors)

    def check_case(self, case, given, expected, source, proof_vectors):
        import rfc8785

        if "effective_standing" in given:
            names = {"hibernation": "Hibernation", "observer": "Observer", "analyst": "Analyst",
                     "operator": "Operator", "admin": "Admin Mode"}
            self.assertEqual(names[classify_trust_tier(given["effective_standing"])], expected["tier"])
        elif case in ("soul-veto", "soul-unknown", "missing-factor", "prior-veto"):
            state = {1: "veto", "unavailable": "unanswered"}.get(given.get("soul"), "clear")
            gate = assess_soul_queries(
                required_frameworks=("demo",), responses=(SoulQueryState("demo", state),),
            )
            # Intentionally provide no standing after Soul fails. Core must stop before reading it.
            if state != "clear":
                result = project_native_core(gate, standing=None, factors=(), weights={}, demand=given["A"])
                self.assertEqual(result.capacity is not None, expected.get("capacityEvaluated", False))
                self.assertIsNone(result.risk)
                return
            standing = calculate_native_base_trust(
                por_contribution=70, root_score=100, peer_share=0, peer_score=0,
                ceilings={"generation": 100, "ial": 95, "trajectory": 100, "adversity": 100},
            )
            factors = tuple(assess_required_factor(
                factor=name, required_signals=(name,), populated_signals={name: 0}, measured_stress=0,
            ) for name in _FACTORS[:given.get("weighted_input_count", 5)])
            weights = dict.fromkeys(_FACTORS, "0.2")
            if case == "missing-factor":
                with self.assertRaises(ValidationError):
                    project_native_core(gate, standing=standing, factors=factors, weights=weights, demand=1)
                return
            result = project_native_core(gate, standing=standing, factors=factors, weights=weights, demand=given["A"])
            projected = project_comparable_envelope(
                demand=given["A"], decision_capacity=given["E"],
                capacity_known=result.capacity.capacity_known, prior_supervision=given["prior_supervision"],
            )
            self.assertEqual(projected.supervision, expected["supervision"])
            self.assertIsNone(projected.margin)
        elif case in ("soul-not-weighted", "legacy-identity", "renamed-legacy"):
            from tests.unit.core._v3_declaration_fixture import complete_core_declaration

            profile = complete_core_declaration(deepcopy(source["deployment_profile"]), source["operation"])
            self.assertTrue(validate_deployment_declaration(rfc8785.dumps(profile)))
            if case == "soul-not-weighted":
                profile["risk_factors"]["soul"] = deepcopy(profile["risk_factors"][_FACTORS[0]])
            elif case == "legacy-identity":
                profile["profile_id"] = given["profile"]
                profile["standing_decay_rate"] = 0.01
                profile.pop("standing_policy")
            else:
                profile["risk_factors"] = {name: profile["risk_factors"][name] for name in _FACTORS[:3]}
                profile.pop("soul_veto")
            with self.assertRaises(ValidationError):
                validate_deployment_declaration(rfc8785.dumps(profile))
        elif case in ("proof-over-lifetime", "proof-at-expiry"):
            fixture_id = "eleven-second-lifetime" if case == "proof-over-lifetime" else "at-expiry"
            fixture = next(item for item in proof_vectors["cases"] if item["id"] == fixture_id)
            context = {**proof_vectors["context"], **fixture.get("context", {}), "subject_kind": "software_agent"}
            keys = {key["kid"]: key for key in proof_vectors["keys"]}
            verifier = InstalledProofVerifier(
                native_schema_bundle(), rfc8785.dumps(keys), rfc8785.dumps(context),
                ("ES256", "EdDSA"), lambda payload, now: True,
            )
            result = verifier.verify(fixture["jws"], now=context["now"], clock_healthy=True)
            self.assertEqual(result.reason, "TP_TIME")
        elif "consumer_proposal" in given:
            original = deepcopy(given["core_result"])
            proposal = given["consumer_proposal"]
            accepted = _preserves_core_constraints(
                given["core_result"], proposal, original["tightenedConstraints"]["profile"],
            )
            self.assertEqual(accepted, expected["consumerAccepted"])
            self.assertEqual(given["core_result"], original)
            if accepted:
                self.assertEqual(proposal, expected["consumer_result"])
        else:
            self.fail(f"Unhandled tagged Core case: {case}")
