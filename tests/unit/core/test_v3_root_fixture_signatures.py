import base64
import json
import unittest
from pathlib import Path
from importlib.util import find_spec


@unittest.skipUnless(all(find_spec(n) for n in ("rfc8785","jsonschema","cryptography")), "install v3-proofs")
class RootFixtureSignatures(unittest.TestCase):
    def test_person_sponsorship_uses_signed_person_bond(self):
        import rfc8785
        from tests.unit.core._v3_root_fixture import RootFixtureAdapter
        from kinetic_trust_library.v3.installed_root import InstalledRootVerifier
        vectors=json.loads((Path(__file__).parents[3]/"spec/proposals/external-root-v1.json").read_text())
        instrument=vectors["instruments"]["person-bond"]
        raw=base64.urlsafe_b64decode(instrument["complete_bytes_base64url"]+"==")
        verifier=InstalledRootVerifier(RootFixtureAdapter(vectors, sponsor_ial=3),"sha256")
        context=rfc8785.dumps(dict(subject=instrument["body"]["subject"],subject_profile="person",
            receiving_zone="zone:fixture",hop_bound=4))
        result=verifier.evaluate(raw,context_bytes=context,evaluated_at=1800000000)
        self.assertEqual(result.score,80)
        self.assertEqual(json.loads(result.projection_bytes),instrument["projection"] if "projection" in instrument else vectors["projection_examples"]["person-bond"])
        from kinetic_trust_library.v3.assessed_root_selection import select_assessed_roots
        from kinetic_trust_library.v3.native_proof_profile import RootProofBinding
        selection=select_assessed_roots((result,),context_bytes=context,evaluated_at=1800000000,algorithm="sha256")
        payload=dict(sub=instrument["body"]["subject"],exp=1800000005,
            ktp=dict(zone="zone:fixture",subject_kind="person",root_instrument=json.loads(result.projection_bytes),
                applicable_ceilings=[]))
        self.assertTrue(RootProofBinding(selection,"zone:fixture")(rfc8785.dumps(payload),1800000000))
        invalid=rfc8785.dumps(dict(subject=instrument["body"]["issuer"],subject_profile="person",
            receiving_zone="zone:fixture",hop_bound=4))
        self.assertEqual(verifier.evaluate(raw,context_bytes=invalid,evaluated_at=1800000000).score,0)

    def test_complete_instrument_witness_and_event_signatures(self):
        import rfc8785
        from tests.unit.core._v3_root_fixture import RootFixtureAdapter
        from kinetic_trust_library.v3.installed_root import InstalledRootVerifier
        vectors=json.loads((Path(__file__).parents[3]/"spec/proposals/external-root-v1.json").read_text())
        adapter=RootFixtureAdapter(vectors, sponsor_ial=3)
        verifier=InstalledRootVerifier(adapter,"sha256")
        for name,lineage,generation in (("bond","sponsored",2),("attestation","guarantor",7)):
            with self.subTest(instrument=name):
                instrument=vectors["instruments"][name]
                raw=base64.urlsafe_b64decode(instrument["complete_bytes_base64url"]+"==")
                context=rfc8785.dumps(dict(subject=instrument["body"]["subject"],subject_profile="software",lineage=lineage,generation=generation,hop_bound=4))
                def evaluate(data=raw,now=1800000000):return verifier.evaluate(data,context_bytes=context,evaluated_at=now)
                adapter.event_jws=()
                current=evaluate()
                projection=json.loads(current.projection_bytes)
                self.assertEqual(projection["status"],"current")
                self.assertEqual(projection["bond_digest" if name=="bond" else "attestation_digest"],instrument["complete_digest"])
                adapter.event_jws=(vectors["events"][name+"-for-cause"]["jws"],)
                self.assertEqual(json.loads(evaluate(now=1800000002).projection_bytes)["reason"],"for_cause_pending")
                adapter.event_jws+=(vectors["events"][name+"-sustained"]["jws"],)
                self.assertEqual(json.loads(evaluate(now=1800000003).projection_bytes)["reason"],"for_cause_sustained")
                adapter.event_jws=()
                envelope=json.loads(raw)
                jws=envelope["instrument_jws"]
                head,payload,signature=jws.split(".")
                envelope["instrument_jws"]=head+"."+payload+"."+("A" if signature[0]!="A" else "B")+signature[1:]
                self.assertEqual(evaluate(rfc8785.dumps(envelope)).score,0)
                if name=="bond":
                    envelope=json.loads(raw);envelope.pop("oracle_witness")
                    self.assertEqual(evaluate(rfc8785.dumps(envelope)).score,0)
                    envelope=json.loads(raw);envelope["oracle_witness"]=envelope["instrument_jws"]
                    self.assertEqual(evaluate(rfc8785.dumps(envelope)).score,0)


if __name__ == "__main__":unittest.main()
