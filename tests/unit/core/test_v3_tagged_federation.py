"""KTP-FEDERATION §6.5. Model signed terms, registry checks and delivery history.

Exercise Library admission and route planning, without claiming transmission,
receiver-side enforcement or persistence of a zone's independent evaluation.
"""
from dataclasses import replace
from fractions import Fraction
from hashlib import sha256
from importlib.util import find_spec
import json
from pathlib import Path
import unittest

from kinetic_trust_library.v3.demand_supplier import _digest
from kinetic_trust_library.v3.federation_records import plan_federation_delivery
from tests.unit.core.test_v3_federation import fixture
from tests.unit.core.test_v3_federation_records import destination
from tests.unit.core.test_v3_imported_standing import CEILINGS
from tests.unit.core.test_v3_person_federation import fixture as person_fixture


def link(terms, kind="behavior"):
    """Use the tagged direction with no additional class cap."""
    import rfc8785
    sender, receiver = terms["parties"]
    verifier, state, operation, profile, _ = fixture(receiving_zone=receiver)
    if sender != "zone-a":
        # Rename the modeled fixture's origin, including its party and signer.
        state.update(json.loads(json.dumps(state).replace("zone-a", sender)))
    agreement = state["agreement"]
    agreement["signed_by"] = terms["signedBy"]
    agreement["directions"][0]["factor"] = terms["factors"][f"{sender}-to-{receiver}"]
    agreement["data_handling"]["attestation_types"] = [kind]
    state["attestation"]["kind"] = kind
    profile["enforcement_classes"]["blue"]["factor_ceiling"] = 1
    state["profile_digest"] = _digest(profile, "sha256")
    verifier = replace(verifier, profile_bytes=rfc8785.dumps(profile))

    def evaluate():
        return verifier.evaluate(actual_operation=operation, evaluated_at=1000, clock_healthy=True)
    return state["attestation"], evaluate


@unittest.skipUnless(find_spec("rfc8785") and find_spec("jsonschema"), "install v3-proofs")
class TaggedFederationTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        raw = (Path(__file__).parents[3] / "spec/proposals/federation-v1.json").read_bytes()
        if sha256(raw).hexdigest() != "17d8b4d30ae8ae350145663b769b3796f41ab0e79111e91bcb6926c9b8c01d77":
            raise AssertionError("federation-v1 differs from RFC v3.0.0")
        cls.cases = {c["id"][:4]: (c["given"], c["expect"])
                     for c in json.loads(raw, parse_float=str)["vectors"]}

    def test_fd31_witnessed_signatures(self):
        given, expect = self.cases["FD31"]
        record = given["attestation"]
        evidence, evaluate = link(given["agreement"], record["type"])
        evidence["signatures"] = [dict(zone_id=sig["zone"], registry_verified=sig["registryKeyMatch"],
            witnessed=sig["zone"] in record["actWitnessedBy"]) for sig in record["signatures"]]
        both = evaluate()
        self.assertEqual(both.admitted, expect["admitted"])
        evidence["signatures"][-1]["registry_verified"] = False
        self.assertFalse(evaluate().admitted)
        evidence["signatures"] = [s for s in evidence["signatures"] if s["witnessed"]]
        self.assertEqual([s["zone_id"] for s in evidence["signatures"]], expect["signaturesCounted"])
        self.assertEqual(evaluate().derive_standing(ceilings=CEILINGS, root_available=True),
                         both.derive_standing(ceilings=CEILINGS, root_available=True))

    def test_fd32_one_link(self):
        given, expect = self.cases["FD32"]
        for terms in given["agreements"].values():
            receiver = terms["parties"][1]
            evidence, evaluate = link(terms)
            result = evaluate()
            self.assertTrue(result.admitted)
            self.assertEqual(result.factor.applied_factor, Fraction(expect[receiver]["atFactor"]))
            if receiver == given["path"][-1]:
                evidence.update(link_count=len(given["path"])-1, earned_in_zone=given["attestation"]["issuedBy"])
                self.assertEqual(evaluate().admitted, expect[receiver]["admitsAttA"])

    def test_fd33_fd39_breach_exposure(self):
        for case in ("FD33", "FD39"):
            given, expect = self.cases[case]
            subject = given.get("subject")
            # FD33 leaves coverage implicit. FD39 supplies the actual reach.
            zones = [terms["parties"][1] for terms in given["agreements"].values()]
            plan = plan_federation_delivery(kind=given["record"]["type"], subject_profile="software",
                breach_anchor="breach", reconciliation_anchor=None, destinations=tuple(destination(zone,
                    standing_admitted=subject is None or zone in subject["standingAdmittedIn"],
                    bond_ever_opened=subject is not None and zone in subject["bondOpenedIn"],
                    attestation_admitted=subject is not None and zone in subject["attestationAdmittedIn"])
                for zone in zones))
            self.assertEqual(plan.required_destinations, tuple(expect["crossesTo"]))
            self.assertEqual(plan.permitted_destinations, plan.required_destinations)
            self.assertEqual(plan.disposition, expect["as"])
            self.assertEqual(plan.closes_receiver_exposure, expect["asReconciled"])

    def test_fd34_positive_evidence_never_sets_a_delta(self):
        given, expect = self.cases["FD34"]
        evidence, evaluate = link(given["agreement"], given["attestation"]["type"])
        result = evaluate()
        self.assertEqual(result.admitted, expect["admitted"])
        self.assertEqual(result.receiving_zone, expect["underPolicyOf"])
        evidence["deltaProposedBySender"] = given["attestation"]["deltaProposedBySender"]
        self.assertFalse(evaluate().admitted)

    def test_fd35_fd37_no_veto_or_delta_delivery(self):
        for case, kind, key in (("FD35", "soul-veto", "eventCrosses"), ("FD37", "delta", "admitted")):
            given, expect = self.cases[case]
            zone = given["crossing"]["to"] if case == "FD35" else given["message"]["to"]
            plan = plan_federation_delivery(kind=kind, subject_profile="software", breach_anchor="breach",
                reconciliation_anchor=None, destinations=(destination(zone, standing_admitted=True),))
            self.assertEqual(bool(plan.permitted_destinations), expect[key])

    def test_fd36_person_signed_acts_only(self):
        given, expect = self.cases["FD36"]
        verifier, state, operation, _ = person_fixture()
        outcomes = []
        for record in given["records"]:
            kind = "person-signed-acts" if record["kind"] == "attestation" else record["kind"]
            state["attestation"].update(kind=kind, signed_act=record.get("signedByPerson", False))
            outcomes.append(verifier.evaluate(actual_operation=operation, evaluated_at=1000, clock_healthy=True).admitted)
        self.assertEqual(outcomes, expect["crosses"])

    def test_fd38_only_locally_earned_standing_is_exportable(self):
        given, expect = self.cases["FD38"]
        evidence, evaluate = link(given["agreements"]["h-b"])
        subject = given["subject"]
        earned = subject["earnedAfterIngress"][given["crossing"]["from"]]
        evidence.update(attested_base=subject["ingress"][0]["admittedEBase"] + earned, exportable_base=earned)
        result = evaluate()
        self.assertEqual(result.exportable_base, expect["zone-h-attestedEBase"])
        self.assertEqual(result.derive_standing(ceilings=CEILINGS, root_available=True).base_trust,
                         expect["zone-b-admittedEBase"])
        evidence["earned_in_zone"] = subject["ingress"][0]["from"]
        self.assertEqual(evaluate().admitted, expect["zone-a-standingReachesB"])

    def test_fd40_notify_only_prior_recipients_with_two_anchors(self):
        given, expect = self.cases["FD40"]
        zones = [terms["parties"][1] for terms in given["agreements"].values()]
        for breach in given["breachRecords"]:
            repair = next(r for r in given["reconciliationRecords"] if r["closes"] == breach["anchor"])
            expected = expect[breach["subject"]]
            profile = "person" if breach["subject"].startswith("person-") else "software"
            plan = plan_federation_delivery(kind="reconciliation-anchored", subject_profile=profile,
                breach_anchor=breach["anchor"], reconciliation_anchor=repair["anchor"],
                destinations=tuple(destination(zone, breach_previously_delivered=zone in breach["crossedTo"])
                                   for zone in zones))
            self.assertEqual(plan.permitted_destinations, tuple(expected["crossesTo"]))
            self.assertEqual([v for _, v in plan.notification_payload], expected["recordCrosses"]["carries"])
            self.assertEqual(plan.closes_receiver_exposure, expected["receiverExposureClosedByIt"])

    def test_record_kinds_cannot_be_agreed_into_standing(self):
        given, _ = self.cases["FD37"]
        for kind in ("breach", "withdrawal-for-cause", "reconciliation-anchored", "reconciliation-record",
                     "silent-veto", "soul-veto", "reconciliation", "standing-delta", "delta", given["message"]["kind"]):
            with self.subTest(kind=kind):
                _, evaluate = link(given["agreement"], kind)
                result = evaluate()
                self.assertFalse(result.admitted)
                self.assertIsNone(result.exportable_base)
