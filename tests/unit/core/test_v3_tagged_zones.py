"""Replay the tagged gateway decisions at the Library boundary.

Topology, affected parties, signed sensor readings and disclosure approvals
are modeled. Receipt signatures and NZ12 proof signing use local test keys.
"""
from dataclasses import replace
from decimal import Decimal
from hashlib import sha256
import json
from pathlib import Path
import unittest

from kinetic_trust_library.errors import ValidationError
from kinetic_trust_library.v3.base_trust import calculate_native_base_trust
from kinetic_trust_library.v3.boundary import AuthenticatedBoundaryContext, InstalledBoundaryVerifier
from kinetic_trust_library.v3.core_projection import project_native_core
from kinetic_trust_library.v3.demand_operation import digest_demand_operation
from kinetic_trust_library.v3.demand_supplier import _digest
from kinetic_trust_library.v3.deployment_declaration import validate_deployment_declaration
from kinetic_trust_library.v3.enclosure import EnclosureInputs, apply_enclosure_risk
from kinetic_trust_library.v3.native_envelope import project_native_envelope
from tests.unit.core.test_v3_deployment_declaration import fixture as deployment
from tests.unit.core.test_v3_egress import fixture as egress
from tests.unit.core.test_v3_enclosure import NAMES, local
from tests.unit.core.test_v3_ingress import HAS_EXTRAS, check, fixture as ingress
from tests.unit.core.test_v3_native_core_projection import soul


@unittest.skipUnless(HAS_EXTRAS, "install v3-proofs")
class TaggedZoneTests(unittest.TestCase):
    def vectors(self, suite, digest, prefix, count):
        raw = (Path(__file__).parents[3] / "spec/proposals" / (suite + "-v1.json")).read_bytes()
        self.assertEqual(sha256(raw).hexdigest(), digest)
        cases = json.loads(raw)["vectors"]
        self.assertEqual([case["id"][:4] for case in cases], [f"{prefix}{i:02}" for i in range(1, count+1)])
        return cases

    def test_boundary(self):
        import rfc8785

        cases = self.vectors("zone-boundary", "3cc0029f108d743d52484d227135fcc670887c1a0d7f423ad994299a2197e146", "ZB", 5)
        for case in cases:
            with self.subTest(case=case["id"]):
                g, e = case["given"], case["expect"]
                profile = deployment()
                if "profile" in g:
                    # Supply the rest of a valid deployment to isolate the missing boundary.
                    validate_deployment_declaration(rfc8785.dumps(profile))
                    profile.update(g["profile"])
                    with self.assertRaises(ValidationError):
                        validate_deployment_declaration(rfc8785.dumps(profile))
                    continue
                # ZB05 names just the resources. Supply the other declaration
                # fields from the in-bounds ZB03 example, including a shared target.
                base = cases[2]["given"]
                parent = None
                if "enclosed" in g:
                    profile["boundary"] = dict(base["boundary"], **g["enclosed"]["boundary"])
                    parent = dict(profile, boundary=dict(base["boundary"], **g["enclosure"]["boundary"]))
                else:
                    profile["boundary"] = g["boundary"]
                act = g.get("act", g.get("ingress", base["act"]))
                op = dict(subject="urn:test:subject", actor="urn:test:"+act["subject"], audience="urn:test:service",
                          operation="urn:test:act", resource=act.get("resource", base["act"]["resource"]),
                          parameters={}, request_id="request-1", replay_domain="urn:test:replay")
                def resolved(p):
                    return {r:[r] for r in p["boundary"]["resources"]}
                state = dict(deployment_digest=_digest(profile, "sha256"), operation_digest=digest_demand_operation(op, algorithm="sha256"),
                             enclosing_deployment_digest=_digest(parent, "sha256") if parent else None,
                             checked_at=1030, expires_at=1037, zone_id=g["enclosed"]["zone"] if parent else "zone-1",
                             enclosure_zone=g["enclosure"]["zone"] if parent else None, topology_epoch=5,
                             subject=op["actor"], subject_class=act["subjectClass"], resource=op["resource"],
                             affected_outside_classes=[g["affects"]["class"]] if "affects" in g else [],
                             authority_within_limits=True, resolved_resources=resolved(profile),
                             enclosing_resolved_resources=resolved(parent) if parent else None)
                class Source:
                    def resolve(self, **kwargs):
                        return AuthenticatedBoundaryContext(rfc8785.dumps(state), b"modeled authority evidence")
                verifier = InstalledBoundaryVerifier(rfc8785.dumps(profile), Source(), "sha256",
                    rfc8785.dumps(parent) if parent else None)
                result = verifier.evaluate(actual_operation=op, evaluated_at=1030, clock_healthy=True)
                if parent:
                    self.assertEqual(result.allowed, e["enclosedDeclarationValid"])
                    self.assertEqual(result.reason, "BOUNDARY_ENCLOSURE")
                elif "ingress" in g:
                    self.assertEqual(result.allowed, e["standing"] != "DENY")
                    self.assertEqual(result.reason, "BOUNDARY_SUBJECT")
                    self.assertEqual(result.review_routes, ((g["affects"]["class"], e["reviewRouteRecorded"]),))
                else:
                    self.assertEqual(result.allowed, e["evaluatedFurther"])
                    self.assertEqual(result.reason, "BOUNDARY_WITHIN" if e["evaluatedFurther"] else "BOUNDARY_RESOURCE")

    def test_nested(self):
        cases = self.vectors("nested-zones", "cf0e421b57f059f2eb86fc7e3d450764f409781f571404f2c449709da3ab093d", "NZ", 16)
        for i, case in enumerate(cases, 1):
            with self.subTest(case=case["id"]):
                g, e = case["given"], case["expect"]
                if i <= 6:
                    self.risk(g, e)
                elif i <= 11:
                    self.receipts(g, e, cases[10]["given"])
                elif i == 12:
                    self.disclosure(g, e)
                elif i == 13:
                    d = g["declaration"]
                    with self.assertRaises(ValidationError):
                        EnclosureInputs(d["depth"], True, d["enclosure"]["reach"],
                                        d["enclosure"]["attenuation_per_class_step"], None, None)
                else:
                    self.topology(g, e)

    def risk(self, g, e):
        ring = g["ring"]
        local_risk = local(g["L"])
        if not ring["depth"]:
            inputs = EnclosureInputs(0, False, 0, 1, None, None)
            with self.assertRaises(ValidationError):
                replace(inputs, signed_risk=g["wild_risk_offered"])
        else:
            inputs = EnclosureInputs(ring["depth"], g["class_step"], ring["reach"],
                                     ring["attenuation_per_class_step"], g["enclosure_signed_R"], g["gateway_reading_G"])
        risk = apply_enclosure_risk(local_risk, inputs)
        self.assertEqual(risk.measured_risk, Decimal(e.get("R", e.get("R_under_reference_form"))))
        self.assertGreaterEqual(risk.measured_risk, local_risk.measured_risk)
        if "input_that_governed" in e:
            self.assertEqual(risk.enclosure_projection.heat, Decimal(g[e["input_that_governed"]]))
        if "attenuation_applied" in e:
            self.assertEqual(risk.enclosure_projection.heat, Decimal(g["enclosure_signed_R"]) * Decimal(e["attenuation_applied"]))
        if "A" in g:
            standing = calculate_native_base_trust(por_contribution=70, root_score=100, peer_share=0, peer_score=0,
                ceilings=dict(generation=100, ial=95, trajectory=100, adversity=100, deployment=g["E_base"]))
            def capacity(enclosure):
                return project_native_core(soul("clear"), standing=standing, factors=local_risk.factors,
                    weights=dict.fromkeys(NAMES, "0.2"), demand=g["A"], enclosure=enclosure).capacity
            raised = capacity(inputs)
            self.assertEqual(raised.measured_effective_trust, Decimal(e["E_trust_under_reference_form"]))
            self.assertEqual(project_native_envelope(raised).supervision, e.get("supervision", "stable"))
            self.assertEqual(raised.relation == "above", e["decision"] == "DENY")
            if "E_trust_local_only_under_reference_form" in e:
                self.assertEqual(capacity(None).measured_effective_trust, Decimal(e["E_trust_local_only_under_reference_form"]))

    def receipts(self, g, e, authority):
        # NZ11 supplies current ancestry independent of each presented path.
        path = authority["presented_ingress_path"]
        now = path[0]["iat"] + 1
        f = ingress(g["ring"]["depth"], evaluated_at=now, path_template=path, subject=path[0]["sub"])
        f["state"]["topology"]["epoch"] = g.get("current_topology_epoch", g["ring"]["topology_epoch"])
        f["session"]["admission_id"] = g.get("current_admission_id", authority["current_admission_id"])
        f["receipts"][:] = [r.copy() for r in g["presented_ingress_path"]]
        f["sign"]()  # replace symbolic signatures and previous-receipt digest links
        def verify():
            return f["verifier"].verify(f["t"].canonical(f["payload"]), now=now, clock_healthy=True)
        if "enclosure_oracle" in g:
            f["source"].unavailable = True
            self.assertEqual(verify().reason, "INGRESS_UNAVAILABLE")
            self.assertEqual(len(f["rings"])-1, e["required_ancestry"])
            ring = g["ring"]
            unavailable = EnclosureInputs(ring["depth"], True, ring["reach"], ring["attenuation_per_class_step"], None, None)
            self.assertEqual(apply_enclosure_risk(local(), unavailable).decision_risk, 1)
            return
        result = verify()
        self.assertEqual(result.depth, g["ring"]["depth"])
        self.assertEqual(result.reason, "INGRESS_VERIFIED" if e["ingress"] == "ADMITTED" else "INGRESS_INVALID")
        if "receipts_verified" in e:
            self.assertEqual(len(result.receipts), e["receipts_verified"])
        if "failing_binding" in e:
            # Changing just the named mismatch and re-signing restores the path.
            for receipt in f["receipts"]:
                key = e["failing_binding"]
                receipt[key] = g["current_"+key]
            f["sign"]()
            self.assertEqual(verify().reason, "INGRESS_VERIFIED")

    def disclosure(self, g, e):
        import rfc8785
        from kinetic_trust_library.v3._readiness_crypto import digest_bytes
        from kinetic_trust_library.v3.native_issuance import InstalledProofIssuer

        f = egress(nested=g)
        projected = f["projector"].evaluate(f["incoming"].compact, evaluated_at=1030, clock_healthy=True)
        issued = InstalledProofIssuer(projected, f["signer"], f["outer_verifier"], "EdDSA", "TEST-ed25519").issue(
            now=1030, clock_healthy=True)
        self.assertEqual(issued.verification.reason, "TP_CLEAR")
        outward = json.loads(issued.payload_bytes)["ktp"]
        expected = e["outward_proof"]
        for field in ("e_base", "r", "e_trust"):
            self.assertEqual(Decimal(str(outward[field])), Decimal(expected[field]))
        self.assertEqual(1 - Decimal(outward["e_trust"])/outward["e_base"], Decimal(expected["r"]))
        self.assertEqual(set(outward["context"].values()), {float(g["enclosure_measure"]["r"])})
        self.assertFalse({"de_dt", "sigma"} & outward.keys())
        self.assertEqual([r["zone_id"] for r in outward["ingress_path"]], [r["zone_id"] for r in expected["ingress_path"]])
        self.assertEqual(outward["ingress_path"], f["original"]["ktp"]["ingress_path"][:-1])
        # Even a disclosure source that approves the entire inner path cannot
        # make the ring's own receipt safe to emit.
        source = f["outward"]
        metadata = json.loads(source.assertion_metadata_bytes)
        full = f["original"]["ktp"]["ingress_path"]
        for bad_path in (full, full[:-2], [full[0], dict(full[1], aud=full[2]["aud"])],
                         [full[0], dict(full[1], topology_epoch=4)],
                         [full[0], dict(full[1], admission_id="different-admission")],
                         [full[0], dict(full[1], sig="different-signature")]):
            metadata["ingress_path"] = bad_path
            bad = replace(source, assertion_metadata_bytes=rfc8785.dumps(metadata))
            f["state"]["outward_claims_digest"] = digest_bytes(bad.produce(evaluated_at=1030), 2)
            with self.assertRaisesRegex(ValidationError, "outward path"):
                replace(f["projector"], outward_claim_source=bad).evaluate(
                    f["incoming"].compact, evaluated_at=1030, clock_healthy=True)

    def topology(self, g, e):
        classes = g["classes"] if "classes" in g else [r["class"] for r in g["topology"]]
        f = ingress(len(classes)-1)
        for ring, name in zip(f["rings"], classes, strict=True):
            ring["enforcement_class"] = name
        result = check(f)
        if e["topology"] == "VALID":
            self.assertEqual(result.reason, "INGRESS_VERIFIED")
            self.assertEqual(result.depth, e["depth_of_innermost"])
            self.assertEqual(sum(a != b for a,b in zip(classes, classes[1:])), e["class_steps"])
        else:
            self.assertEqual(result.reason, "INGRESS_INVALID")
            self.assertEqual([name for name,_ in f["calls"]], ["state"])
