import json
import unittest
from dataclasses import replace
from pathlib import Path
from types import SimpleNamespace
from importlib.util import find_spec
from unittest.mock import patch
from kinetic_trust_library.errors import ValidationError
from kinetic_trust_library.v3.assessed_root_selection import select_assessed_roots
from kinetic_trust_library.v3.demand_supplier import _digest
from kinetic_trust_library.v3.installed_standing import AuthenticatedStandingEvidence, InstalledStandingVerifier


@unittest.skipUnless(find_spec("rfc8785") and find_spec("jsonschema"), "install v3-proofs")
class InstalledStandingTests(unittest.TestCase):
    def test_software_history_scores_published_friction_boundaries(self):
        from decimal import Decimal
        from kinetic_trust_library.v3.software_por import score_software_resilience

        path = Path(__file__).parents[3] / "spec/proposals/por-friction-boundaries-v3.json"
        for case in json.loads(path.read_text())["cases"]:
            with self.subTest(case=case["id"]):
                expected = case["expected"]
                act = dict(attestation_id=case["id"], friction=case["friction"],
                           action_risk=case["action_risk"], outcome=case["outcome"],
                           friction_category=expected["category"] or "CALM")
                if not expected["valid"]:
                    with self.assertRaises(ValidationError):
                        score_software_resilience([act])
                    continue
                result = score_software_resilience([act])
                self.assertEqual(result.score, Decimal(expected["resilience_score_contribution"]))
                with self.assertRaises(ValidationError):
                    score_software_resilience([act, act])
                act["friction_category"] = expected["mismatched_declared_category"]
                with self.assertRaises(ValidationError):
                    score_software_resilience([act])

    def test_assessed_root_ratio_reaches_standing_without_display_rounding(self):
        import rfc8785
        from kinetic_trust_library.v3.installed_root import InstalledRootVerifier,AuthenticatedRootInstrument
        vectors=json.loads((Path(__file__).parents[3]/"spec/proposals/demand-supplier-v1.json").read_text())
        root_vectors=json.loads((Path(__file__).parents[3]/"spec/proposals/external-root-v1.json").read_text())
        profile=vectors["deployment_profile"]
        body=root_vectors["instruments"]["attestation"]["body"]
        body["inputs"].update(declared_exposure=1,anchored_capacity=3)
        operation={**vectors["operation"],"actor":body["subject"]}
        context=rfc8785.dumps(dict(subject=body["subject"],subject_profile="software",generation=7,lineage="guarantor",
            hop_bound=profile["external_root"]["hop_bound"],deployment_digest=_digest(profile,"sha256")))
        class RootAdapter:
            def verify(self,*args,**kwargs):return AuthenticatedRootInstrument(rfc8785.dumps(body),())
        assessed=InstalledRootVerifier(RootAdapter(),"sha256").evaluate(b"modeled authenticated 1/3 root",context_bytes=context,evaluated_at=1800000000)
        roots=select_assessed_roots((assessed,),context_bytes=context,evaluated_at=1800000000,algorithm="sha256")
        class StandingAdapter:
            def verify(self,*args,**kwargs):return AuthenticatedStandingEvidence(rfc8785.dumps(dict(subject=body["subject"],generation=7,
                identity_assurance_level=3,trajectory_length=20000,por_contribution=70,peer_score=0,maximum_adversity_friction=.9,
                crisis_exposure=True,additional_ceilings={})))
        result=InstalledStandingVerifier(rfc8785.dumps(profile),StandingAdapter(),"sha256").evaluate(b"standing",
            roots=roots,actual_operation=operation,evaluated_at=1800000000)
        self.assertEqual(result.base.base_trust,80)
        self.assertEqual((assessed.score_numerator,assessed.score_denominator),(100,3))

    def check_history_is_scored_once(self, verifier, first, body, facts):
        """One decision needs it several times. Another history has a score of its own."""
        def evaluate():
            return verifier.evaluate(b"standing evidence", **facts)

        with patch("kinetic_trust_library.v3.installed_standing.score_software_resilience",
                   side_effect=AssertionError):
            self.assertEqual(evaluate().base, first.base)
        act, = body["resilience_history"]
        act["action_risk"] = 0.5
        self.assertLess(evaluate().base.raw_base, first.base.raw_base)
        act.update(friction=0.5, friction_category="HIGH")
        self.assertEqual(dict(evaluate().base.ceilings)["adversity"], 80)
        act["friction_category"] = "CRISIS"
        for _ in range(3):
            with self.assertRaisesRegex(ValidationError, "inconsistent category"):
                evaluate()
        act.update(friction=0.9, action_risk=0.9)
        self.assertEqual(evaluate().base, first.base)

        # An adapter exchanges the bytes after they were read. The score stays with those.
        import rfc8785
        from kinetic_trust_library.v3 import installed_standing
        before = rfc8785.dumps({**body, "resilience_history": [{**act, "attestation_id": "before"}]})
        after = rfc8785.dumps({**body, "resilience_history": []})
        given = AuthenticatedStandingEvidence(before)
        read = installed_standing._parse_jcs_object

        def read_and_exchange(raw):
            found = read(raw)
            if raw is before:
                object.__setattr__(given, "body_bytes", after)
            return found

        def verifier_of(evidence):
            return replace(verifier, adapter=SimpleNamespace(verify=lambda *_, **more: evidence))

        with patch.object(installed_standing, "_parse_jcs_object", read_and_exchange):
            exchanged = verifier_of(given).evaluate(b"standing evidence", **facts)
        self.assertEqual(exchanged.base, first.base)
        self.assertEqual(exchanged.authenticated_body_bytes, before)
        honest = verifier_of(AuthenticatedStandingEvidence(after)).evaluate(b"standing evidence", **facts)
        self.assertEqual(honest.base.base_trust, 0)

    def test_derived_ceilings_no_root_cap_and_context_binding(self):
        import rfc8785
        vectors = json.loads((Path(__file__).parents[3] / "spec/proposals/demand-supplier-v1.json").read_text())
        profile, operation = vectors["deployment_profile"], vectors["operation"]
        for generation, expected in ((0, 25), (7, 70)):
            lineage = "sponsored" if generation < 3 else "guarantor"
            body = dict(subject=operation["actor"], generation=generation, identity_assurance_level=3,
                        trajectory_length=20000, por_contribution=70, peer_score=0,
                        maximum_adversity_friction=.8, crisis_exposure=False, additional_ceilings={})
            class Adapter:
                def verify(self, *args, **kwargs):
                    if "root_selection" not in kwargs:
                        raise AssertionError("provider cannot check the supplied candidate inventory")
                    self_selection = kwargs["root_selection"]
                    if self_selection is not roots:
                        raise AssertionError("standing provider received another candidate set")
                    return AuthenticatedStandingEvidence(rfc8785.dumps(body))
            root_context = rfc8785.dumps(dict(subject=operation["actor"], subject_profile="software",
                generation=generation, lineage=lineage, hop_bound=3, deployment_digest=_digest(profile,"sha256")))
            roots = select_assessed_roots((), context_bytes=root_context, evaluated_at=1030, algorithm="sha256")
            installed = InstalledStandingVerifier(rfc8785.dumps(profile), Adapter(), "sha256")
            result = installed.evaluate(b"standing evidence", roots=roots, actual_operation=operation, evaluated_at=1030)
            self.assertEqual(result.base.base_trust, expected)
            self.assertEqual(dict(result.base.ceilings)["ial"], 95)
            self.assertIs(result.roots, roots)
            self.assertEqual(result.original_evidence, b"standing evidence")
            for friction, crisis, ceiling in ((.5, False, 80), (.7, False, 90), (.9, True, 100)):
                body["maximum_adversity_friction"] = friction
                body["crisis_exposure"] = crisis
                boundary = installed.evaluate(b"standing evidence", roots=roots, actual_operation=operation, evaluated_at=1030)
                self.assertEqual(dict(boundary.base.ceilings)["adversity"], ceiling)
            history_verifier = InstalledStandingVerifier(
                rfc8785.dumps(profile), Adapter(), "sha256", require_resilience_history=True,
            )
            with self.assertRaises(ValidationError):
                history_verifier.evaluate(b"standing evidence", roots=roots, actual_operation=operation, evaluated_at=1030)
            for field in ("por_contribution", "maximum_adversity_friction", "crisis_exposure"):
                del body[field]
            body["resilience_history"] = [
                dict(attestation_id="act-1", friction=0.9, friction_category="CRISIS",
                     action_risk=0.9, outcome="success"),
            ]
            history_result = history_verifier.evaluate(
                b"standing evidence", roots=roots, actual_operation=operation, evaluated_at=1030,
            )
            self.assertEqual(history_result.base.base_trust, 10)
            self.assertEqual(dict(history_result.base.ceilings)["adversity"], 100)
            self.check_history_is_scored_once(history_verifier, history_result, body, dict(
                roots=roots, actual_operation=operation, evaluated_at=1030))
            with self.assertRaises(ValidationError):
                installed.evaluate(b"standing evidence", roots=roots, actual_operation=operation, evaluated_at=1031)


if __name__ == "__main__": unittest.main()
