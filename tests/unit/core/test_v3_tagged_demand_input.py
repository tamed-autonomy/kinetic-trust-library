"""Replay the released demand-input cases at the installed Library boundaries."""

from copy import deepcopy
from decimal import Decimal, ROUND_HALF_UP
from importlib.util import find_spec
import json
from pathlib import Path
import unittest

from kinetic_trust_library.errors import ValidationError
from kinetic_trust_library.v3.assessed_root_selection import select_assessed_roots
from kinetic_trust_library.v3.core_projection import NativeCoreContext, project_classified_native_core
from kinetic_trust_library.v3.demand_classification import InstalledDemandClassifier
from kinetic_trust_library.v3.demand_operation import digest_demand_operation
from kinetic_trust_library.v3.demand_supplier import _digest
from kinetic_trust_library.v3.deployment_declaration import validate_deployment_declaration
from kinetic_trust_library.v3.installed_demand import InstalledDemandVerifier
from kinetic_trust_library.v3.installed_environment import AuthenticatedEnvironmentEvidence, InstalledEnvironmentVerifier
from kinetic_trust_library.v3.installed_root import AuthenticatedRootInstrument, InstalledRootVerifier
from kinetic_trust_library.v3.installed_soul import AuthenticatedSoulResponse, InstalledSoulVerifier
from kinetic_trust_library.v3.installed_standing import AuthenticatedStandingEvidence, InstalledStandingVerifier
from kinetic_trust_library.v3.native_envelope import project_native_envelope
from tests.unit.core._v3_declaration_fixture import complete_core_declaration, fixture_boundary, rebind_valid_supplier
from tests.unit.core.test_v3_installed_demand_verifier import FixtureAdapter, VECTORS


_SPEC = Path(__file__).parents[3] / "spec/proposals"


@unittest.skipUnless(all(find_spec(name) for name in ("rfc8785", "jsonschema", "cryptography")), "install v3-proofs")
class TaggedDemandInputTests(unittest.TestCase):
    def test_tagged_demand_input_contract(self):
        vectors = json.loads((_SPEC / "demand-input-v1.json").read_text())["vectors"]
        kickoff = next(case for case in vectors if case["id"].startswith("DI10-"))
        for case in vectors:
            case_id = case["id"].split("-", 1)[0]
            with self.subTest(case=case["id"]):
                if case_id == "DI09":
                    self.check_stadium_migration(case["given"], case["expect"], kickoff["given"])
                else:
                    self.check_installed_case(case_id, case["given"], case["expect"], kickoff["given"], kickoff["expect"])

    def check_stadium_migration(self, given, expected, kickoff):
        import rfc8785

        weights = {name: Decimal(value) for name, value in given["weights_v2_1_0"].items()
                   if name != given["removed"]}
        total = sum(weights.values())
        self.assertEqual(total, Decimal(given["remaining_sum"]))
        rounded = {name: (weight / total).quantize(Decimal("0.01"), rounding=ROUND_HALF_UP)
                   for name, weight in weights.items()}
        residual = Decimal(1) - sum(rounded.values())
        self.assertEqual(residual, Decimal(expected["residual"]))
        rounded[max(weights, key=weights.get)] += residual
        self.assertEqual(sum(rounded.values()), Decimal(expected["rounded_sum"]))
        self.assertEqual(rounded, {name: Decimal(weight) for name, weight in expected["weights"].items()})
        fixture = json.loads(VECTORS.read_text())
        declaration = complete_core_declaration(fixture["deployment_profile"], fixture["operation"])
        for name, weight in rounded.items():
            declaration["risk_factors"][name]["weight"] = float(weight)
        installed = validate_deployment_declaration(rfc8785.dumps(declaration))
        self.assertEqual({name: row["weight"] for name, row in installed["risk_factors"].items()}, kickoff["weights"])

    def check_installed_case(self, case, given, expected, kickoff, kickoff_expected):
        import rfc8785

        fixture = json.loads(VECTORS.read_text())
        operation = fixture["operation"]
        operation["actor"] = "agent:guarantor:7gen:optimized:a1b2c3d4"
        profile = complete_core_declaration(fixture["deployment_profile"], operation)
        factors = profile["risk_factors"]
        for name, weight in kickoff["weights"].items():
            factors[name]["weight"] = weight
        declaration = profile["demand_inputs"]["moment_criticality"]
        if case == "DI02":
            declaration["supplier"] = "requester"
        elif case == "DI02b":
            declaration["supplier"] = "ticketing-agent-sidecar"
        elif case == "DI03":
            del profile["demand_inputs"]
        elif case == "DI06":
            declaration["signals"] = ["time.window.business_hours_active"]
        elif case == "DI07":
            factors["moment_criticality"] = dict(factors["evidence_density"], weight=0.15)
        elif case == "DI08":
            for factor, weight in zip(factors.values(), given["weights"]):
                factor["weight"] = weight
        declaration["freshness"]["max_age_seconds"] = given.get("freshness_seconds", 60)
        raw_profile = rfc8785.dumps(profile)
        if expected.get("declarationValid") is False and case != "DI02b":
            with self.assertRaises(ValidationError):
                validate_deployment_declaration(raw_profile)
            if case in ("DI02", "DI06"):
                with self.assertRaises(ValidationError):
                    InstalledDemandVerifier(raw_profile, rfc8785.dumps(fixture["supplier_profile_payload"]),
                        rfc8785.dumps(fixture["verification_profile_payload"]), FixtureAdapter(fixture, fixture["context"]), "sha256")
            self.assertEqual(rfc8785.dumps(profile), raw_profile)
            return

        validate_deployment_declaration(raw_profile)
        signed = next(item for item in fixture["cases"] if item["id"] == "valid-value")
        observed_at = given.get("observed_at", 1000)
        now = given.get("evaluated_at", 1030)
        supplied_operation = deepcopy(operation)
        if case == "DI05":
            supplied_operation["request_id"] = given["bound_to"]
            operation["request_id"] = given["request"]
        signed["payload"].update(
            supplier=declaration["supplier"], value=given.get("value", kickoff["demand_input"]["value"]),
            observed_at=observed_at, issued_at=observed_at,
            operation_digest=digest_demand_operation(supplied_operation, algorithm="sha256"),
        )
        rebind_valid_supplier(fixture)
        review = dict(fixture["context"], supplier_acts_for_requester=given.get("supplier_acts_for_requester", False))
        verifier = InstalledDemandVerifier(raw_profile, rfc8785.dumps(fixture["supplier_profile_payload"]),
            rfc8785.dumps(fixture["verification_profile_payload"]), FixtureAdapter(fixture, review), "sha256")
        facts = dict(actual_operation=operation, evaluated_at=now)
        assessment = verifier.evaluate(signed["jws"].encode(), clock_healthy=True, **facts)
        self.assertEqual(assessment.observed_value is not None, expected.get("valueAccepted", case == "DI10"))
        if case == "DI02b":
            self.assertEqual(assessment.reason, "supplier_path")
            return
        if expected.get("readsAs") == "maximal":
            self.assertEqual(assessment.decision_reading, Decimal(1))
        else:
            self.assertEqual(assessment.decision_reading, Decimal(str(signed["payload"]["value"])))

        baseline = Decimal(given.get("A_before", kickoff["A"]))

        class Classifier:
            def classify(self, operation_bytes, *, criticality, classifier_profile_bytes):
                return baseline + criticality * 10

        classifier = InstalledDemandClassifier(raw_profile, Classifier(), "sha256", rfc8785.dumps({
            "id": "urn:ktp:classifier:tagged-demand-input", "version": "test-v1",
            "unit": "urn:ktp:unit:action-risk-points", "formula": "baseline + 10 * moment_criticality",
        }))
        demand = classifier.classify(assessment, **facts)
        self.assertEqual(demand.baseline_demand, baseline)
        self.assertEqual(demand.demand, baseline + assessment.decision_reading * 10)
        core = self.project_core(profile, raw_profile, operation, now, demand, kickoff["normalized_inputs"])
        self.assertEqual(core.capacity.demand, demand.demand)
        self.assertEqual(core.risk.measured_risk, Decimal(str(expected.get("R", kickoff_expected["R"]))))
        self.assertEqual(core.standing.base_trust, Decimal(given.get("E_base", kickoff["E_base"])))
        self.assertEqual(core.capacity.measured_effective_trust, Decimal(str(expected.get("E_trust", kickoff_expected["E_trust"]))))
        self.assertGreaterEqual(demand.demand, Decimal(expected.get("A_after_at_least", kickoff["A"])))
        envelope = project_native_envelope(core.capacity)
        self.assertEqual(envelope.supervision, expected.get("supervision", "silent_veto"))

    def project_core(self, profile, raw_profile, operation, now, demand, normalized):
        import rfc8785

        root = json.loads((_SPEC / "external-root-v1.json").read_text())["instruments"]["attestation"]["body"]
        root.update(subject=operation["actor"], start_time=900, end_time=1200)
        root["inputs"].update(declared_exposure=100, anchored_capacity=100)

        class Root:
            def verify(self, *args, **kwargs):
                return AuthenticatedRootInstrument(rfc8785.dumps(root), ())

        class Standing:
            def verify(self, *args, **kwargs):
                return AuthenticatedStandingEvidence(rfc8785.dumps(dict(
                    subject=operation["actor"], generation=7, identity_assurance_level=3,
                    trajectory_length=20000, por_contribution=70, peer_score=0,
                    maximum_adversity_friction=0.9, crisis_exposure=True, additional_ceilings={},
                )))

        class Environment:
            def verify(self, *args, **kwargs):
                return AuthenticatedEnvironmentEvidence(rfc8785.dumps({"factors": {
                    name: {"signals": dict.fromkeys(row["signals"], normalized[name]), "measured_stress": normalized[name]}
                    for name, row in profile["risk_factors"].items()
                }}), ("body.hardware.bmc_reachable",))

        class Soul:
            def query(self, *, required_frameworks, **kwargs):
                return tuple(AuthenticatedSoulResponse(name, "clear", b"tagged fixture") for name in required_frameworks)

        context = rfc8785.dumps(dict(subject=operation["actor"], subject_profile="software", generation=7, lineage="guarantor",
            hop_bound=profile["external_root"]["hop_bound"], deployment_digest=_digest(profile, "sha256")))
        candidate = InstalledRootVerifier(Root(), "sha256").evaluate(b"root", context_bytes=context, evaluated_at=now)
        roots = select_assessed_roots((candidate,), context_bytes=context, evaluated_at=now, algorithm="sha256")
        facts = dict(actual_operation=operation, evaluated_at=now)
        standing = InstalledStandingVerifier(raw_profile, Standing(), "sha256").evaluate(b"standing", roots=roots, **facts)
        environment = InstalledEnvironmentVerifier(raw_profile, Environment(), "sha256").evaluate(b"environment", **facts)
        soul = InstalledSoulVerifier(raw_profile, Soul(), "sha256").evaluate(**facts)
        return project_classified_native_core(soul, standing=standing, environment=environment, demand=demand,
            context=NativeCoreContext(raw_profile, rfc8785.dumps(operation), now, "sha256"),
            boundary=fixture_boundary(profile, operation, now))
