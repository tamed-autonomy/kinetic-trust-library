"""Native five-factor trajectory integrity and independently anchored head."""
import json
import unittest
from pathlib import Path
from importlib.util import find_spec
from kinetic_trust_library.v3.trajectory import (AuthenticatedGenesisSponsorship,AuthenticatedTrajectoryContext,
    InstalledTrajectoryVerifier,TrajectoryStateUnavailable)
from tests.unit.core._v3_genesis_bond import genesis_bond


@unittest.skipUnless(all(find_spec(n) for n in ("rfc8785","jsonschema","cryptography")), "install v3-proofs")
class TrajectoryTests(unittest.TestCase):
    def test_level3_classical_floor_cannot_be_downgraded_by_registry(self):
        import rfc8785
        from cryptography.hazmat.primitives import hashes,serialization
        from cryptography.hazmat.primitives.asymmetric import ec,ed25519,ed448,utils
        from kinetic_trust_library.v3 import _trajectory_reference as t
        vectors=json.loads((Path(__file__).parents[3]/"spec/proposals/trajectory-signatures-v3.json").read_text())
        for kind in ("Ed448","ES384","Ed25519"):
            with self.subTest(kind=kind):
                record=json.loads(json.dumps(vectors["cases"][0]["record"]))
                record.update(conformance_level=3,evaluation_profile_digest=t.digest({"fixture":"level3-profile"},3))
                keys={};private={}
                for role,byte in (("agent",17),("oracle",34)):
                    private[role]=(ec.derive_private_key(byte,ec.SECP384R1()) if kind=="ES384" else
                        ed448.Ed448PrivateKey.from_private_bytes(bytes([byte])*57) if kind=="Ed448" else
                        ed25519.Ed25519PrivateKey.from_private_bytes(bytes([byte])*32))
                    public=private[role].public_key()
                    key=dict(kid=role+"-strong-test",subject="agent-test" if role=="agent" else "oracle-test",zone_id="zone-test",
                        purpose=t.AGENT_TYPE if role=="agent" else t.ORACLE_TYPE,alg="ES384" if kind=="ES384" else "EdDSA",
                        kty="EC" if kind=="ES384" else "OKP",crv="P-384" if kind=="ES384" else kind,
                        revoked=False,not_before=1780000000,not_after=1840000000)
                    if kind=="ES384":
                        numbers=public.public_numbers();key.update(x=t.b64(numbers.x.to_bytes(48,"big")),y=t.b64(numbers.y.to_bytes(48,"big")))
                    else:key["x"]=t.b64(public.public_bytes(serialization.Encoding.Raw,serialization.PublicFormat.Raw))
                    keys[key["kid"]]=key
                def sign(payload,role):
                    key=keys[role+"-strong-test"]
                    message=(t.b64(t.canonical(dict(alg=key["alg"],kid=key["kid"],typ=key["purpose"])))+"."+t.b64(t.canonical(payload))).encode()
                    if kind=="ES384":
                        r,s=utils.decode_dss_signature(private[role].sign(message,ec.ECDSA(hashes.SHA384())))
                        signature=r.to_bytes(48,"big")+min(s,t.ORDERS["ES384"]-s).to_bytes(48,"big")
                    else:signature=private[role].sign(message)
                    return message.decode()+"."+t.b64(signature)
                record["agent_signature"]=sign(t.body(record),"agent")
                record["oracle_attestation"]["oracle_signature"]=sign(t.oracle_payload(record),"oracle")
                record["record_hash"]=t.record_digest(record)
                expected={**vectors["cases"][0]["trusted_context"],"trusted_level":3,
                    "trusted_profile_digest":record["evaluation_profile_digest"],"minimum_record_format":t.VERSION}
                policy,bond,bond_context,expected["sponsorship_repair_profile_digest"]=genesis_bond(record,now=1800000000,algorithm="sha384")
                state=dict(checked_at=1800000000,context=expected,head=t.head_binding(record),predecessor=None,predecessor_context=None,migration=None)
                class Adapter:
                    def resolve(self,**kwargs):return AuthenticatedTrajectoryContext(rfc8785.dumps(state),rfc8785.dumps(keys),b"fixture-anchored-head",
                        AuthenticatedGenesisSponsorship(record["record_hash"],bond,bond_context,sponsor_ial=3,sponsor_commitments=()))
                result=InstalledTrajectoryVerifier(rfc8785.dumps(expected),Adapter(),sponsorship_repair_verifier=policy).verify(rfc8785.dumps(record),now=1800000000,clock_healthy=True)
                self.assertEqual(result.reason,"TRAJECTORY_INVALID" if kind=="Ed25519" else "TRAJECTORY_VERIFIED")

    def test_tagged_genesis_and_successor_with_published_signatures(self):
        import rfc8785
        from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat, load_der_public_key
        from kinetic_trust_library.v3 import _trajectory_reference as t

        path = Path(__file__).parents[3] / "spec/proposals/trajectory-signatures-v3.json"
        cases = json.loads(path.read_bytes())["cases"]
        now = 1800000000
        previous = previous_context = None
        birth = cases[0]["record"]
        # The published records say nothing about the bond, which a deployment must check too.
        policy, bond, bond_context, selected = genesis_bond(birth, now=now)
        for case in cases:
            with self.subTest(case=case["id"]):
                record, expected = case["record"], case["expected"]
                context = dict(case["trusted_context"], minimum_record_format=t.VERSION,
                               sponsorship_repair_profile_digest=selected)
                keys = {}
                for role in ("agent", "oracle"):
                    binding = case[f"{role}_binding"]
                    public = load_der_public_key(t.unb64(binding["public_key_spki_der_base64url"]))
                    kid = binding["key_id"]
                    keys[kid] = dict(
                        kid=kid, subject=binding["subject"], zone_id=binding["zone_id"],
                        purpose=binding["purpose"], alg=binding["algorithm"],
                        kty="OKP", crv="Ed25519",
                        x=t.b64(public.public_bytes(Encoding.Raw, PublicFormat.Raw)),
                        revoked=False, not_before=1780000000, not_after=1840000000,
                    )
                state = dict(checked_at=now, context=context, head=expected["final_head_binding"],
                             predecessor=previous, predecessor_context=previous_context, migration=None)

                class Adapter:
                    def resolve(self, **kwargs):
                        return AuthenticatedTrajectoryContext(
                            rfc8785.dumps(state), rfc8785.dumps(keys), b"modeled authenticated fixture head",
                            AuthenticatedGenesisSponsorship(birth["record_hash"], bond, bond_context, sponsor_ial=3, sponsor_commitments=()),
                        )

                verifier = InstalledTrajectoryVerifier(rfc8785.dumps(context), Adapter(), sponsorship_repair_verifier=policy)
                raw = rfc8785.dumps(record)
                result = verifier.verify(raw, now=now, clock_healthy=True)
                self.assertEqual(result.reason, "TRAJECTORY_VERIFIED")
                self.assertEqual(result.canonical_record_bytes, raw)
                self.assertEqual(result.record_hash, expected["record_hash"])
                self.assertEqual(result.commit_intent, expected["commit_intent"])
                self.assertEqual(t.canonical(t.body(record)).decode(), expected["agent_payload_utf8"])
                self.assertEqual(t.canonical(t.oracle_payload(record)).decode(), expected["oracle_payload_utf8"])
                previous, previous_context = record, context

    def test_signed_native_records_head_continuity_and_no_legacy_fallback(self):
        import rfc8785
        from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
        from cryptography.hazmat.primitives.serialization import Encoding,PublicFormat
        from kinetic_trust_library.v3 import _trajectory_reference as t
        vectors=json.loads((Path(__file__).parents[3]/"spec/proposals/trajectory-signatures-v3.json").read_text())
        cases=vectors["cases"]
        records=[json.loads(json.dumps(c["record"])) for c in cases]
        private={role:Ed25519PrivateKey.from_private_bytes(bytes([byte])*32) for role,byte in (("agent",17),("oracle",34))}
        keys={}
        for role in private:
            binding=cases[0][role+"_binding"]
            keys[binding["key_id"]]=dict(kid=binding["key_id"],subject=binding["subject"],zone_id=binding["zone_id"],purpose=binding["purpose"],
                alg="EdDSA",kty="OKP",crv="Ed25519",x=t.b64(private[role].public_key().public_bytes(Encoding.Raw,PublicFormat.Raw)),
                revoked=False,not_before=1780000000,not_after=1840000000)
        def sign(payload,role):
            kid=cases[0][role+"_binding"]["key_id"]
            message=(t.b64(t.canonical(dict(alg="EdDSA",kid=kid,typ=keys[kid]["purpose"])))+"."+t.b64(t.canonical(payload))).encode()
            return message.decode()+"."+t.b64(private[role].sign(message))
        def seal(record):
            record["agent_signature"]=sign(t.body(record),"agent")
            record["oracle_attestation"]["oracle_signature"]=sign(t.oracle_payload(record),"oracle")
            record["record_hash"]=t.record_digest(record)
        expected={**cases[0]["trusted_context"],"minimum_record_format":"ktp-trajectory-v3"}
        now=1800000000
        state=dict(checked_at=now,context=expected,head=t.head_binding(records[0]),predecessor=None,predecessor_context=None,migration=None)
        class Adapter:
            unavailable=False
            calls=0
            genesis_binding=None
            bond=bond_context=None
            def resolve(self,**kwargs):
                self.calls+=1
                if self.unavailable:raise TrajectoryStateUnavailable()
                return AuthenticatedTrajectoryContext(rfc8785.dumps(state),rfc8785.dumps(keys),b"fixture-authenticated-commit-and-unique-head",
                    genesis_sponsorship=self.genesis_binding if self.bond is None else AuthenticatedGenesisSponsorship(
                        (state["predecessor"] or state["head"])["record_hash"],self.bond,self.bond_context,sponsor_ial=3,sponsor_commitments=()))
        adapter=Adapter()
        verifier=InstalledTrajectoryVerifier(rfc8785.dumps(expected),adapter)
        def verify(record):return verifier.verify(rfc8785.dumps(record),now=now,clock_healthy=True)
        self.assertEqual(verify(records[0]).reason,"TRAJECTORY_SPONSORSHIP_REQUIRED")
        from dataclasses import replace
        from kinetic_trust_library.errors import ValidationError
        from kinetic_trust_library.v3.trajectory import _seconds
        from kinetic_trust_library.v3.demand_supplier import _digest
        from tests.unit.core.test_v3_sponsorship_repair import fixture as sponsorship_fixture
        sponsorship,opening,bond_context,bond_bytes,bond_body,_=sponsorship_fixture()
        birth=int(_seconds(records[0]["timestamp"]))
        bond_body.update(subject=records[0]["agent_id"],start_time=birth,end_time=birth+10)
        bond_context["subject"]=records[0]["agent_id"]
        opening.update(subject=records[0]["agent_id"],opened_at=birth,checked_at=now,expires_at=now+7,
            context_digest=_digest(bond_context,"sha256"),body_digest=_digest(bond_body,"sha256"))
        expected["sponsorship_repair_profile_digest"]=_digest(json.loads(sponsorship.profile_bytes),"sha256")
        original_verifier=verifier
        sponsorship=replace(sponsorship,expected_zone=records[0]["zone_id"])
        opening["zone_id"]=records[0]["zone_id"]
        verifier=replace(verifier,expected_context_bytes=rfc8785.dumps(expected),sponsorship_repair_verifier=sponsorship)
        self.assertEqual(verify(records[0]).reason,"TRAJECTORY_INVALID")
        adapter.genesis_binding=AuthenticatedGenesisSponsorship(records[0]["record_hash"],bond_bytes,rfc8785.dumps(bond_context),sponsor_ial=3,sponsor_commitments=())
        result=verify(records[0])
        self.assertEqual(result.reason,"TRAJECTORY_VERIFIED")
        self.assertEqual(result.record_hash,records[0]["record_hash"])
        self.assertEqual(result.commit_intent,t.commit_intent(records[0]))
        self.assertTrue(result.genesis_sponsorship.eligible)
        for start,end,opened in ((birth+1,birth+10,birth),(birth-10,birth,birth-10)):
            bond_body.update(start_time=start,end_time=end)
            opening.update(opened_at=opened,body_digest=_digest(bond_body,"sha256"))
            self.assertEqual(verify(records[0]).reason,"TRAJECTORY_INVALID")
        bond_body.update(start_time=birth,end_time=birth+10)
        opening.update(opened_at=birth,body_digest=_digest(bond_body,"sha256"))
        opening["counts"]["act-outside-decision"]=2
        self.assertEqual(verify(records[0]).reason,"TRAJECTORY_INVALID")
        state.update(head=t.head_binding(records[1]),predecessor=records[0],predecessor_context=expected)
        self.assertEqual(verify(records[1]).reason,"TRAJECTORY_INVALID")
        opening["counts"]["act-outside-decision"]=0
        self.assertEqual(verify(records[1]).reason,"TRAJECTORY_VERIFIED")
        state.update(head=t.head_binding(records[0]),predecessor=None,predecessor_context=None)
        adapter.genesis_binding=replace(adapter.genesis_binding,record_hash="sha256:"+"0"*64)
        self.assertEqual(verify(records[0]).reason,"TRAJECTORY_INVALID")
        with self.assertRaises(ValidationError):replace(verifier,sponsorship_repair_verifier=None)
        expected.pop("sponsorship_repair_profile_digest");verifier=original_verifier;adapter.genesis_binding=None
        from tests.unit.core.test_v3_federated_sponsorship import fixture as cross_fixture
        cross,cross_state,cross_body,cross_bond,cross_context=cross_fixture(records[0]["agent_id"],records[0]["zone_id"],birth+1)
        cross_state.update(checked_at=now,expires_at=now+7)
        cross_body["end_time"]=birth+2;cross_state["body_digest"]=_digest(cross_body,"sha256")
        cross_state["current"]["commitments"][1]["expires_at"]=birth+2
        expected["federated_sponsorship_profile_digest"]=_digest(json.loads(cross.profile_bytes),"sha256")
        verifier=replace(original_verifier,expected_context_bytes=rfc8785.dumps(expected),federated_sponsorship_verifier=cross)
        adapter.genesis_binding=AuthenticatedGenesisSponsorship(records[0]["record_hash"],cross_bond,cross_context,sponsor_ial=3)
        historical=verify(records[0])
        self.assertEqual(historical.reason,"TRAJECTORY_VERIFIED")
        self.assertTrue(historical.genesis_federated_sponsorship.opening_valid)
        self.assertFalse(historical.genesis_federated_sponsorship.active)
        established=adapter.genesis_binding
        adapter.genesis_binding=replace(established,sponsor_ial=None)
        self.assertEqual(verify(records[0]).reason,"TRAJECTORY_INVALID")
        adapter.genesis_binding=established
        cross_state["current"]["severance_at"]=birth
        self.assertEqual(verify(records[0]).reason,"TRAJECTORY_INVALID")
        cross_state["current"]["severance_at"]=birth+1
        self.assertEqual(verify(records[0]).reason,"TRAJECTORY_VERIFIED")
        state.update(head=t.head_binding(records[1]),predecessor=records[0],predecessor_context=expected)
        self.assertEqual(verify(records[1]).reason,"TRAJECTORY_VERIFIED")
        state.update(head=t.head_binding(records[0]),predecessor=None,predecessor_context=None)
        expected.pop("federated_sponsorship_profile_digest")
        policy,adapter.bond,adapter.bond_context,expected["sponsorship_repair_profile_digest"]=genesis_bond(records[0],now=now)
        verifier=replace(original_verifier,expected_context_bytes=rfc8785.dumps(expected),sponsorship_repair_verifier=policy)
        legacy_shape = json.loads(json.dumps(cases[0]["record"]))
        legacy_shape["oracle_attestation"]["risk_factors"]["moment_criticality"] = 0.1
        seal(legacy_shape)
        state["head"] = t.head_binding(legacy_shape)
        self.assertEqual(verify(legacy_shape).reason,"TRAJECTORY_INVALID")
        state.update(head=t.head_binding(records[1]),predecessor=records[0],predecessor_context=expected)
        self.assertEqual(verify(records[1]).reason,"TRAJECTORY_VERIFIED")
        changed=json.loads(json.dumps(records[1]));changed["action"]["details"]["nested"]["enabled"]=False
        def replace_payload(token,payload):
            head,_,signature=token.split(".")
            return head+"."+t.b64(t.canonical(payload))+"."+signature
        changed["agent_signature"]=replace_payload(changed["agent_signature"],t.body(changed))
        changed["oracle_attestation"]["oracle_signature"]=replace_payload(changed["oracle_attestation"]["oracle_signature"],t.oracle_payload(changed))
        changed["record_hash"]=t.record_digest(changed);state["head"]=t.head_binding(changed)
        self.assertEqual(verify(changed).reason,"TRAJECTORY_INVALID")
        changed=json.loads(json.dumps(records[1]));changed["previous_state"]["e_base"]=19;seal(changed);state["head"]=t.head_binding(changed)
        self.assertEqual(verify(changed).reason,"TRAJECTORY_INVALID")
        state["head"]=t.head_binding(records[1]);state["head"]["record_hash"]=records[0]["record_hash"]
        self.assertEqual(verify(records[1]).reason,"TRAJECTORY_INVALID")
        state["head"]=t.head_binding(records[1]);state["checked_at"]=now-1
        self.assertEqual(verify(records[1]).reason,"TRAJECTORY_UNAVAILABLE")
        state["checked_at"]=now;adapter.unavailable=True
        self.assertEqual(verify(records[1]).reason,"TRAJECTORY_UNAVAILABLE")
        adapter.unavailable=False
        migration_private=Ed25519PrivateKey.from_private_bytes(bytes([51])*32)
        migration_key={**keys[cases[0]["agent_binding"]["key_id"]],"kid":"migration-test-key","subject":"migration-authority",
            "purpose":t.MIGRATION_TYPE,"x":t.b64(migration_private.public_key().public_bytes(Encoding.Raw,PublicFormat.Raw))}
        keys[migration_key["kid"]]=migration_key
        genesis=json.loads(json.dumps(records[0]))
        checkpoint=dict(checkpoint_version=t.MIGRATION_TYPE,checkpoint_id="migration-1",agent_id=genesis["agent_id"],zone_id=genesis["zone_id"],
            issued_at="2026-09-06T11:59:00Z",expires_at="2026-09-06T12:01:00Z",legacy_chain_id="legacy-chain",legacy_sequence=9,
            legacy_record_hash=t.digest({"fixture":"legacy-head"},2),legacy_archive_digest=t.digest({"fixture":"archive"},2),
            new_chain_id=genesis["chain_id"],new_genesis_record_id=genesis["record_id"],new_genesis_timestamp=genesis["timestamp"],
            conformance_level=2,evaluation_profile_digest=genesis["evaluation_profile_digest"],approved_state=genesis["current_state"],
            revalidation_evidence_digest=t.digest({"fixture":"independent-revalidation"},2))
        message=(t.b64(t.canonical(dict(alg="EdDSA",kid=migration_key["kid"],typ=t.MIGRATION_TYPE)))+"."+t.b64(t.canonical(checkpoint))).encode()
        token=message.decode()+"."+t.b64(migration_private.sign(message))
        checkpoint_digest=t.digest_bytes(token.encode(),2)
        genesis["migration_checkpoint"]=checkpoint_digest;seal(genesis)
        state.update(head=t.head_binding(genesis),predecessor=None,predecessor_context=None,migration=dict(token=token,
            checkpoint_digest=checkpoint_digest,approved_state=genesis["current_state"],activated_at="2026-09-06T12:00:01Z"))
        self.assertEqual(verify(genesis).reason,"TRAJECTORY_VERIFIED")
        state["migration"]["activated_at"]="2026-09-06T12:00:00Z"
        self.assertEqual(verify(genesis).reason,"TRAJECTORY_INVALID")
        state["migration"]["activated_at"]=checkpoint["expires_at"]
        self.assertEqual(verify(genesis).reason,"TRAJECTORY_INVALID")


if __name__ == "__main__":unittest.main()
