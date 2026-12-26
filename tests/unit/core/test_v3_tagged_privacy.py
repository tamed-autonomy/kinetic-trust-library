"""Library projections of the tagged P cases with modeled archive and disposal sources.

The vectors describe deployment outcomes. These checks cannot establish policy
legitimacy, inventory completeness, irreversible deletion or recovery fencing.
"""

from dataclasses import replace
from hashlib import sha256
import json
from pathlib import Path
import unittest

from kinetic_trust_library.v3.privacy_evidence import (
    InstalledPrivacyEvidenceReader, InstalledPrivacyEvidenceVerifier,
)
from tests.unit.core.test_v3_privacy_erasure import NOW, erase, install, verify
from tests.unit.core.test_v3_privacy_evidence import HAS_EXTRAS, check, fixture, read
from tests.unit.core.test_v3_privacy_issuance import fixture as issuance_fixture, issue

SUITE = Path(__file__).parents[3] / "spec/proposals/human-privacy-lifecycle-v1.json"
PRODUCT_ONLY = {"P14-revocation-erasure": "Persist revocation and separately authorize re-enrollment."}


@unittest.skipUnless(HAS_EXTRAS, "install v3-proofs")
class TaggedPrivacyTests(unittest.TestCase):
    def test_privacy_projections(self):
        raw = SUITE.read_bytes()
        self.assertEqual(sha256(raw).hexdigest(), "a6e9128061bdee9ffd5da0f773ee0ff477e1634fc464b0617e8b02f4aba7d2db")
        cases = [v for v in json.loads(raw)["vectors"] if v["id"].startswith("P")]
        self.assertEqual([case["id"][:3] for case in cases], [f"P{i:02}" for i in range(1, 16)])
        for case in cases:
            if case["id"] in PRODUCT_ONLY:
                continue
            key = case["id"][:3]
            with self.subTest(case=case["id"]):
                if key in ("P01", "P02", "P15"):
                    self.access(key)
                elif key == "P03":
                    self.correction()
                elif key in ("P11", "P12", "P13"):
                    self.archive(key)
                else:
                    for level in (1, 2, 3):
                        with self.subTest(level=level):
                            self.accounting(key, level)

    def access(self, key):
        f = fixture(purpose="local-analysis" if key == "P02" else "review")
        self.assertEqual(check(f).reason, "PRIVACY_OUTER_INTEGRITY_ONLY")
        reader = InstalledPrivacyEvidenceReader(f["verifier"], f["access"])
        raw = f["t"].canonical(f["envelope"])
        if key == "P15":
            f["access"].unavailable = True
            result = read(f)
            self.assertEqual(result.reason, "PRIVACY_ACCESS_UNAVAILABLE")
            self.assertIsNone(result.plaintext_bytes)
            return

        # The independent authority approved only its original operation.
        if key == "P01":
            changes = [dict(parameters={"purpose": purpose}) for purpose in ("ranking", "loyalty")]
        else:
            f["operation"]["parameters"] = {"purpose": "local-analysis"}
            changes = [dict(actor="urn:sensor"), dict(audience="urn:export-recipient"),
                       dict(resource="urn:raw-messages")]
        self.assertEqual(read(f).plaintext_bytes, f["original"])
        for change in changes:
            denied = reader.open(raw, actual_operation=dict(f["operation"], **change), now=110, clock_healthy=True)
            self.assertEqual(denied.reason, "PRIVACY_ACCESS_INVALID")
            self.assertIsNone(denied.plaintext_bytes)

    def correction(self):
        from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
        from cryptography.exceptions import InvalidSignature

        f = issuance_fixture()
        t = f["t"]
        original = f["plaintext"]
        signer = Ed25519PrivateKey.generate()
        signature = signer.sign(original)
        f["plaintext"] = t.canonical(dict(record=t.b64(original), signature=t.b64(signature)))
        f["state"]["plaintext_digest"] = t.digest_bytes(f["plaintext"], 2)
        first = issue(f)
        f["metadata"].update(sequence=2, previous_hash=first.record_hash, envelope_id="entry-2")
        f["context"]["envelope_id"] = "entry-2"
        f["issuer"] = replace(f["issuer"], expected_context_bytes=t.canonical(f["context"]))
        correction = dict(supersedes=first.record_hash, authority="reviewer", reason="incorrect association",
                          replacement="corrected")
        f["plaintext"] = t.canonical(correction)
        f["state"]["plaintext_digest"] = t.digest_bytes(f["plaintext"], 2)
        second = issue(f)
        self.assertEqual(json.loads(second.envelope_bytes)["previous_hash"], first.record_hash)
        for entry, envelope_id in ((first, "entry-1"), (second, "entry-2")):
            f["context"]["envelope_id"] = envelope_id
            f["archive"].envelope = json.loads(entry.envelope_bytes)
            verifier = InstalledPrivacyEvidenceVerifier(t.canonical(f["context"]), f["archive"])
            recovered = InstalledPrivacyEvidenceReader(verifier, f["access"]).open(
                entry.envelope_bytes, actual_operation=f["operation"], now=110, clock_healthy=True)
            self.assertEqual(recovered.reason, "PRIVACY_BYTES_RECOVERED_UNREVIEWED")
            payload = json.loads(recovered.plaintext_bytes)
            if entry is first:
                self.assertEqual(t.unb64(payload["record"]), original)
                signer.public_key().verify(t.unb64(payload["signature"]), original)
            else:
                self.assertEqual(payload, correction)
                with self.assertRaises(InvalidSignature):
                    signer.public_key().verify(signature, recovered.plaintext_bytes)

    def accounting(self, key, level):
        from kinetic_trust_library.v3 import _human_reference as h

        receipt, source, verifier = install(level)
        if key == "P04":
            f = fixture(original=b"legacy plaintext")
            self.assertEqual(read(f).reason, "PRIVACY_BYTES_RECOVERED_UNREVIEWED")
            # Disposing the new encrypted backup cannot dispose the old primary.
            erase(source, 2, crypto=True)
            self.assertEqual(verify(verifier, receipt).status, "partial")
            receipt["status"] = "complete"
        elif key in ("P05", "P06"):
            # Include every path in the trusted inventory before disposal.
            survivor = "other-subject-wrapper" if key == "P05" else "backup-recovery"
            receipt["keys"].append(dict(key_id=survivor, shared=False, disposition="active", destruction_digest=None))
            receipt["copies"][2]["key_ids"].append(survivor)
            receipt["inventory_digest"] = h.digest(h.inventory_body(receipt), level)
            source.inventory = replace(source.inventory, inventory_digest=receipt["inventory_digest"])
            for i in range(4):
                erase(source, i, crypto=i == 2)
        elif key == "P07":
            for i in range(4):
                erase(source, i, crypto=i == 2)
            self.assertEqual(verify(verifier, receipt).status, "complete")
            receipt["copies"][2]["disposition"] = "deleted"
        elif key == "P08":
            for i in range(3):
                erase(source, i, crypto=i == 2)
            self.assertEqual(verify(verifier, receipt).status, "partial")
            erase(source, 3)
            source.inventory = replace(source.inventory, recipient_acknowledgements={})
        elif key == "P09":
            for i in range(4):
                erase(source, i, crypto=i == 2)
            self.assertEqual(verify(verifier, receipt).status, "complete")
            source.inventory = replace(source.inventory, inventory_version=4, inventory_complete=False)
        elif key == "P10":
            for i in (0, 1, 3):
                erase(source, i)
            hold = dict(exception_id="hold", purpose_id="security-audit", delete_by=NOW,
                        access_policy_digest=h.digest({"access": "reviewer"}, level),
                        authorization_digest=h.digest({"authority": "auditor", "review_at": NOW-1}, level))
            receipt["copies"][2].update(disposition="retained", retention=hold)
            source.inventory = replace(source.inventory, retention_authorizations={"backup": h.digest(hold, level)})
            result = verify(verifier, receipt)
            self.assertEqual((result.status, result.overdue_retention_copy_ids), ("partial", ("backup",)))
            receipt["status"] = "complete"
        else:
            self.fail(key)
        self.assertEqual(verify(verifier, receipt).reason, "ERASURE_INVALID")

    def archive(self, key):
        f = fixture()
        if key == "P11":
            f["access"].unavailable = True
            result = read(f)
            self.assertEqual(result.envelope.reason, "PRIVACY_OUTER_INTEGRITY_ONLY")
            self.assertEqual(result.reason, "PRIVACY_ACCESS_UNAVAILABLE")
        elif key == "P12":
            result = InstalledPrivacyEvidenceReader(f["verifier"], f["access"]).open(
                b"", actual_operation=f["operation"], now=110, clock_healthy=True)
            self.assertEqual(result.reason, "PRIVACY_INVALID")
            self.assertIsNone(result.envelope.record_hash)
            self.assertFalse(f["access"].calls)
        else:
            # An authentic restored envelope cannot supply its own access authority.
            self.assertEqual(read(f).plaintext_bytes, f["original"])
            f["access"].calls.clear()
            f["access"].unavailable = True
            f["state"]["checked_at"] += 1
            result = read(f)
            self.assertEqual(result.reason, "PRIVACY_ACCESS_UNAVAILABLE")
            self.assertIsNone(result.plaintext_bytes)
            self.assertEqual(f["access"].calls[0]["checked_at"], 111)
            f["state"]["checked_at"] = f["envelope"]["delete_after"]
            f["access"].calls.clear()
            result = read(f)
            self.assertEqual(result.reason, "PRIVACY_RETENTION_EXPIRED")
            self.assertFalse(f["access"].calls)
        self.assertIsNone(result.plaintext_bytes)
