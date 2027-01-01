"""Compose software checks with the real signed native readiness fixture."""
def check_strong_signature(test,v,f,issuer,claims,combined,operation):
    """The ES384/Ed448 formula issues and consumes; a SHA-384 deployment requires it."""
    import json,rfc8785
    from dataclasses import replace
    from kinetic_trust_library.errors import ValidationError
    from kinetic_trust_library.v3.demand_supplier import _digest
    from tests.unit.core._v3_record_signer import record_signer
    original=dict(f["key"]);registered=f["state"]["signing_keys_digest"]
    strong=dict(json.loads(v.signature_profile_bytes),formula="software-decision-es384-ed448-v1",algorithms=["ES384","EdDSA"])
    consumer=replace(v,signature_profile_bytes=rfc8785.dumps(strong),
        profile_bytes=rfc8785.dumps(dict(json.loads(v.profile_bytes),signature_profile_digest=_digest(strong,"sha256"))))
    for curve in ("P-384","Ed448"):
        jwk,private=record_signer(curve)
        f["key"].pop("y",None);f["key"].update(jwk)
        f["state"]["signing_keys_digest"]=_digest({f["key"]["kid"]:f["key"]},"sha256")
        class Signer:
            def sign(self,message,**kwargs):return private(message)
        with test.subTest(software_signature=curve):
            issued=replace(issuer,consumer=consumer,signer=Signer(),algorithm=jwk["alg"]).issue(
                combined,actual_operation=operation,evaluated_at=1000,clock_healthy=True)
            test.assertTrue(issued.verification.conditional_consumption)
            with test.assertRaises(ValidationError):replace(issuer,signer=Signer(),algorithm=jwk["alg"]).issue(
                combined,actual_operation=operation,evaluated_at=1000,clock_healthy=True)
    f["key"].clear();f["key"].update(original);f["state"]["signing_keys_digest"]=registered
    evidence=v.evidence_verifier
    evidence=replace(evidence,algorithm="sha384",profile_bytes=rfc8785.dumps(dict(json.loads(evidence.profile_bytes),
        deployment_digest=_digest(json.loads(evidence.deployment_profile_bytes),"sha384"))))
    with test.assertRaisesRegex(ValidationError,"requires the ES384/Ed448"):replace(v,evidence_verifier=evidence)


def leased_request(*,level="stable",stress={},live_stress={},delay=0):
    """One permitted request in a small zone with hand-back, where trust is 30 at most, and a decision about it."""
    from types import SimpleNamespace
    from tests.unit.core._v3_hand_back_declaration import DECLARED
    from tests.unit.core._v3_native_fixture import NativeDeployment,history
    from tests.unit.core._v3_software_fixture import evidence_fixture
    from tests.unit.core._v3_supervision_fixture import Supervising
    def declare(deployment):
        del deployment["envelope_thresholds"]
        deployment["hand_back"]=DECLARED
    native=NativeDeployment(edit=declare,thresholds=None)
    native.history,native.demand,native.delay=history((100,0.9,"CRISIS",0.999)),5,delay
    native.stress,native.live_stress,native.readiness_evaluated_at=stress,live_stress,native.now
    policy=native.supervision=Supervising(native.operation,native.deployment)
    policy.profile["participants"]=evidence_fixture(native.operation,native.deployment,zone="zone:alpha")["profile"]["supervision_participants"]
    if level!="stable":native.supervision_evidence=dict(supervision_statements=policy.statements(level))
    result=native.evaluate()
    given=consumption_inputs(native.policy,result,native.operation,native.deployment,now=native.now)
    given.body["result"]["supervision"]=level;del given.body["result"]["margin"]
    for numbers in (given.body["result"],given.f["state"]["assessment"]):numbers.update(autonomyDemand=5,environmentalCapacity=25)
    facts=dict(actual_operation=native.operation,evaluated_at=native.now,clock_healthy=True)
    return SimpleNamespace(**vars(given),native=native,result=result,facts=facts,use=lambda:given.v.evaluate(given.sign(),result,**facts))


def consumption_inputs(native,combined,operation,deployment,now=1000):
    """Model everything that a software decision needs besides the native result."""
    import hashlib,json,rfc8785
    from types import SimpleNamespace
    from tests.unit.core._v3_clearance_fixture import fixture,install_management,install_authority
    from tests.unit.core._v3_software_fixture import evidence_fixture
    from tests.unit.core.test_v3_software_decision_signature import fixture as signed_fixture
    from kinetic_trust_library.v3.demand_supplier import _digest
    from kinetic_trust_library.v3.software_evidence import AuthenticatedSoftwarePrerequisite
    from kinetic_trust_library.v3.software_consumption import InstalledSoftwareConsumptionVerifier
    cf=fixture(native,combined,operation,deployment,now)
    management_state,_=install_management(cf,operation,deployment,combined,now);authority=install_authority(cf,operation,deployment,now)
    f=evidence_fixture(operation,deployment,now,zone=cf["state"]["zone"])
    _,key,sp,body,sign=signed_fixture()
    sp.update(zone=cf["state"]["zone"],execution_profile_digest=f["profile"]["execution_profile_digest"],policy_digest=f["profile"]["policy_digest"])
    key.update(f["key"])
    for kind in ("lease","intent"):
        # Vendor original signed formats are authenticated by the installed
        # Source; this fixture models that boundary, not real grant signatures.
        projection=rfc8785.dumps(cf["state"][kind])
        f["prerequisites"].append(AuthenticatedSoftwarePrerequisite(kind,"source-contract-original-bytes",
            b"modeled authenticated complete original signed "+kind.encode()+b":"+projection,projection))
    carrier=() if combined.association.carrier_binding is None else (combined.association.carrier_binding.compact_carrier.encode("ascii"),)
    order=["readiness",*(["geometry_carrier"] if carrier else []),"lease","intent"]
    policies=(native.adjudication_verifier,) if native.adjudication_verifier is not None else native.adjudication_verifiers
    gates=[dict(gate_id=json.loads(a.profile_bytes)["gate_id"],profile_digest=_digest(json.loads(a.profile_bytes),"sha256"),
        required=json.loads(a.profile_bytes)["gate_required"]) for a in policies]
    order.extend("adjudication:"+g["gate_id"] for g in gates if g["required"])
    adjudication_tokens=tuple(a.token_bytes for a in combined.adjudications if a.gate_required)
    p=dict(id="software-consumer:a",version=1,zone=cf["state"]["zone"],formula="native-duration-software-consumption-v1",
        clearance_profile_digest=_digest(json.loads(cf["verifier"].profile_bytes),"sha256"),
        evidence_profile_digest=_digest(f["profile"],"sha256"),signature_profile_digest=_digest(sp,"sha256"),
        prerequisite_order=order,original_artifact_contract="authenticated-vendor-grant-intent-v1")
    if gates:p["adjudication_profiles"]=gates
    v=InstalledSoftwareConsumptionVerifier(cf["verifier"],f["v"],rfc8785.dumps(sp),rfc8785.dumps(p))
    body.update(request_binding=f["state"]["request_binding"],request_digest=_digest(f["state"]["request_binding"],"sha256"),
        proof_digest="sha256:"+hashlib.sha256(combined.association.compact_proof.encode("ascii")).hexdigest(),
        evidence_digest=_digest(f["records"],"sha256"),consumption_epoch=1,evaluated_at=now,expires_at=now+4,
        prerequisite_digests=["sha256:"+hashlib.sha256(b).hexdigest() for b in
            (combined.readiness.decision_bytes,*carrier,*(a.artifact_bytes for a in f["prerequisites"]),*adjudication_tokens)])
    # The modeled live reading supports 36.02, and the geometry asks for at least 35.
    f["state"]["assessment"].update(autonomyDemand=35.1,environmentalCapacity=36)
    body["result"]=dict(autonomyDemand=35.1,environmentalCapacity=36,capacityKnown=True,
        repairPathVerified=True,supervisionAvailable=True,supervision="stable",margin=0.025,rationale=["current calibrated software assessment"],
        tightenedConstraints=dict(profile="software-substrate-execution-v1",ceilings=[dict(magnitude=k,max=n) for k,n in f["state"]["requested_magnitudes"].items()]))
    return SimpleNamespace(v=v,p=p,f=f,cf=cf,key=key,sp=sp,body=body,sign=sign,gates=gates,carrier=carrier,
        adjudication_tokens=adjudication_tokens,management_state=management_state,authority=authority)


def check_consumption(test,native,combined,operation,deployment,checkpoint_inputs):
    import hashlib,json,rfc8785
    from dataclasses import replace
    from tests.unit.core._v3_clearance_fixture import fixture,install_management,install_authority
    from kinetic_trust_library.v3.demand_supplier import _digest
    from kinetic_trust_library.v3.software_consumption import InstalledSoftwareConsumptionVerifier
    inputs=consumption_inputs(native,combined,operation,deployment)
    v,p,f,cf,key,sp,body,sign=(getattr(inputs,name) for name in ("v","p","f","cf","key","sp","body","sign"))
    gates,carrier,adjudication_tokens=inputs.gates,inputs.carrier,inputs.adjudication_tokens
    management_state,authority=inputs.management_state,inputs.authority
    if carrier:
        from kinetic_trust_library.errors import ValidationError
        with test.assertRaises(ValidationError):replace(v,profile_bytes=rfc8785.dumps(dict(p,prerequisite_order=["readiness","lease","intent"])))
    if gates:
        from kinetic_trust_library.errors import ValidationError
        weak=dict(p);weak.pop("adjudication_profiles")
        with test.assertRaises(ValidationError):replace(v,profile_bytes=rfc8785.dumps(weak))
        wrong=json.loads(rfc8785.dumps(p));wrong["adjudication_profiles"][0]["profile_digest"]="sha256:"+"0"*64
        with test.assertRaises(ValidationError):replace(v,profile_bytes=rfc8785.dumps(wrong))
        wrong=json.loads(rfc8785.dumps(p));wrong["adjudication_profiles"][0]["required"]=int(wrong["adjudication_profiles"][0]["required"])
        with test.assertRaises(ValidationError):replace(v,profile_bytes=rfc8785.dumps(wrong))
    def evaluate(previous=None):return v.evaluate(sign(),combined,actual_operation=operation,evaluated_at=1000,clock_healthy=True,previous_assessment=previous)
    good=evaluate()
    test.assertTrue(good.verified,good.reason);test.assertTrue(good.conditional_consumption,good.reason);test.assertFalse(good.action_permitted)
    test.assertEqual(good.expires_at,1001);test.assertEqual(good.native_constraints_bytes,combined.tightened_constraints_bytes)
    conditions=json.loads(good.commit_conditions_bytes)
    for name in ("repair","ambient"):
        test.assertEqual(conditions[name+"_state"],json.loads(getattr(combined,name).authenticated_state_bytes))
        test.assertEqual(conditions[name+"_evidence_digest"],
            "sha256:"+hashlib.sha256(getattr(combined,name).source_evidence_bytes).hexdigest())
    test.assertEqual(conditions["human_eligibility"],None if combined.human is None else dict(
        decision_digest="sha256:"+hashlib.sha256(combined.human.decision_body_bytes).hexdigest(),
        current_context_digest="sha256:"+hashlib.sha256(combined.human.authenticated_context_bytes).hexdigest()))
    test.assertEqual(str(good.restriction_projection.margin),"0.025")
    if not gates and not carrier:
        from tests.unit.core.test_v3_tagged_software import check_signed_cases
        check_signed_cases(test, body, evaluate, cf["state"]["lease"])
    from tests.unit.core._v3_software_checkpoint_checks import check_software_checkpoint
    check_software_checkpoint(test,v,f,cf,management_state,authority,good,body,sign,operation,checkpoint_inputs)
    # Private installed operation policy, rather than a candidate assertion,
    # determines whether a repair path is required. Exercise the real consumer.
    original_v=v
    f["profile"]["repair_dependent_classes"]=[]
    f["state"]["profile_digest"]=_digest(f["profile"],"sha256")
    alternate_evidence=replace(f["v"],profile_bytes=rfc8785.dumps(f["profile"]))
    alternate_policy=dict(p,evidence_profile_digest=_digest(f["profile"],"sha256"))
    v=replace(v,evidence_verifier=alternate_evidence,profile_bytes=rfc8785.dumps(alternate_policy))
    repair=next(r for r in f["records"] if r["kind"]=="repair_path")
    supervisors=next(r for r in f["records"] if r["kind"]=="supervision_availability")
    repair["value"]=False;supervisors["value"]=False;supervisors["available_supervision_levels"]=[]
    f["refresh"]();body["evidence_digest"]=_digest(f["records"],"sha256")
    body["result"].update(repairPathVerified=False,supervisionAvailable=False)
    # Neither level needs a reachable supervisor, but a self-check must have taken place.
    for level,reason in (("stable","SOFTWARE_CONDITIONAL_CONSUMPTION"),("metacognitive","SOFTWARE_SUPERVISION_REQUIRED")):
        body["result"]["supervision"]=level
        available=evaluate();test.assertEqual((available.reason,available.conditional_consumption),(reason,level=="stable"))
        test.assertFalse(available.hand_back_required);test.assertEqual(available.supervision,level)
    body["result"]["supervision"]="silent_veto"
    f["state"]["existing_supervision"]="assisted"
    for ceiling in body["result"]["tightenedConstraints"]["ceilings"]:ceiling["max"]=0
    test.assertFalse(evaluate().conditional_consumption)
    f["state"]["existing_supervision"]="stable"
    for ceiling in body["result"]["tightenedConstraints"]["ceilings"]:ceiling["max"]=f["state"]["requested_magnitudes"][ceiling["magnitude"]]
    repair["value"]=True;supervisors["value"]=True;supervisors["available_supervision_levels"]=["assisted","regulated"]
    f["profile"]["repair_dependent_classes"]=["write"]
    f["state"]["profile_digest"]=_digest(f["profile"],"sha256")
    f["refresh"]();v=original_v
    body["evidence_digest"]=_digest(f["records"],"sha256")
    body["result"].update(repairPathVerified=True,supervisionAvailable=True,supervision="stable")
    baseline=json.loads(rfc8785.dumps(body))
    # Capacity vetoes have a required envelope policy code, independently of
    # signature validity. This same check runs before issuer signing.
    f["state"]["assessment"]["environmentalCapacity"]=30
    body["result"].update(environmentalCapacity=30,supervision="silent_veto")
    body["result"].pop("margin",None)
    for ceiling in body["result"]["tightenedConstraints"]["ceilings"]:ceiling["max"]=0
    for code in (None,"OTHER_POLICY"):
        if code is None:body["result"].pop("policyCode",None)
        else:body["result"]["policyCode"]=code
        rejected=evaluate();test.assertFalse(rejected.verified)
        test.assertEqual(rejected.reason,"SOFTWARE_CAPACITY_POLICY_CODE_REQUIRED")
        pending=v.prepare_issuance(rfc8785.dumps({k:x for k,x in body.items() if k!="signature"}),combined,
            actual_operation=operation,evaluated_at=1000,clock_healthy=True,algorithm="EdDSA",kid=key["kid"])
        test.assertFalse(pending.issuance_prepared)
    body["result"]["policyCode"]="KINETIC_CAPACITY_EXCEEDED"
    rejected=evaluate();test.assertTrue(rejected.verified,rejected.reason)
    test.assertFalse(rejected.conditional_consumption)
    f["state"]["assessment"]["environmentalCapacity"]=36
    body.clear();body.update(json.loads(rfc8785.dumps(baseline)))
    mutations=[("epoch",lambda:body.update(consumption_epoch=2)),
        ("proof",lambda:body.update(proof_digest="sha256:"+"0"*64)),
        ("prerequisites",lambda:body.update(prerequisite_digests=body["prerequisite_digests"][:-1])),
        ("workload",lambda:body["request_binding"].update(workload_id="workload:other")),
        ("demand widening",lambda:body["result"].update(autonomyDemand=34)),
        ("capacity widening",lambda:body["result"].update(environmentalCapacity=46)),
        ("ceiling widening",lambda:body["result"]["tightenedConstraints"]["ceilings"][0].update(max=1025)),
        ("late expiry",lambda:body.update(expires_at=1005)),
        ("evaluation before evidence",lambda:body.update(evaluated_at=998)),
        ("wrong margin",lambda:body["result"].update(margin=0.2))]
    if carrier:
        mutations.extend([("omitted carrier",lambda:body["prerequisite_digests"].pop(1)),
            ("substituted carrier",lambda:body["prerequisite_digests"].__setitem__(1,"sha256:"+"0"*64)),
            ("reordered carrier",lambda:body["prerequisite_digests"].reverse())])
    if adjudication_tokens:
        mutations.append(("substituted adjudication",lambda:body["prerequisite_digests"].__setitem__(-1,"sha256:"+"0"*64)))
    if len(adjudication_tokens)>1:
        mutations.append(("reordered adjudication",lambda:body["prerequisite_digests"].__setitem__(slice(-2,None),list(reversed(body["prerequisite_digests"][-2:])))))
    for label,mutate in mutations:
        body.clear();body.update(json.loads(rfc8785.dumps(baseline)));mutate()
        with test.subTest(software=label):test.assertFalse(evaluate().conditional_consumption)
    body.clear();body.update(json.loads(rfc8785.dumps(baseline)));body["result"].pop("margin")
    test.assertTrue(evaluate().conditional_consumption)
    if adjudication_tokens:
        body["prerequisite_digests"].append(body["prerequisite_digests"][-1])
        from kinetic_trust_library.errors import ValidationError
        with test.assertRaises(ValidationError):evaluate()
    body.clear();body.update(json.loads(rfc8785.dumps(baseline)))
    from kinetic_trust_library.v3.software_issuance import InstalledSoftwareDecisionIssuer
    from kinetic_trust_library.errors import ValidationError
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
    calls=[];intervene={"value":False}
    class Claims:
        def produce(self,**kwargs):return rfc8785.dumps({k:v for k,v in body.items() if k!="signature"})
    class Signer:
        def sign(self,message,*,algorithm,kid):
            calls.append((algorithm,kid))
            if intervene["value"]:cf["state"]["lease"]["revoked"]=True
            return Ed25519PrivateKey.from_private_bytes(bytes(range(32))).sign(message)
    issuer=InstalledSoftwareDecisionIssuer(v,Claims(),Signer(),"EdDSA",key["kid"])
    preparation=v.prepare_issuance(Claims().produce(),combined,actual_operation=operation,evaluated_at=1000,clock_healthy=True,
        algorithm="EdDSA",kid=key["kid"])
    test.assertTrue(preparation.issuance_prepared);test.assertFalse(preparation.verified)
    test.assertFalse(preparation.conditional_consumption);test.assertIsNone(preparation.decision_bytes)
    test.assertIsNone(preparation.commit_conditions_bytes)
    issued=issuer.issue(combined,actual_operation=operation,evaluated_at=1000,clock_healthy=True)
    test.assertTrue(issued.verification.conditional_consumption)
    test.assertEqual(calls,[("EdDSA",key["kid"])])
    check_strong_signature(test,v,f,issuer,Claims(),combined,operation)
    for patch in (dict(crv="Ed448"),dict(kty="EC"),dict(x="AA")):
        original_key=dict(f["key"]);f["key"].update(patch)
        f["state"]["signing_keys_digest"]=_digest({f["key"]["kid"]:f["key"]},"sha256")
        with test.assertRaises(ValidationError):issuer.issue(combined,actual_operation=operation,evaluated_at=1000,clock_healthy=True)
        test.assertEqual(len(calls),1)
        f["key"].clear();f["key"].update(original_key)
        f["state"]["signing_keys_digest"]=_digest({f["key"]["kid"]:f["key"]},"sha256")
    from kinetic_trust_library.v3.native_issuance import _segment
    original_key=dict(f["key"])
    f["key"].update(alg="ES256",kty="EC",crv="P-256",x=_segment(bytes(32)),y=_segment(bytes(32)))
    f["state"]["signing_keys_digest"]=_digest({f["key"]["kid"]:f["key"]},"sha256")
    with test.assertRaises(ValidationError):replace(issuer,algorithm="ES256").issue(combined,actual_operation=operation,evaluated_at=1000,clock_healthy=True)
    test.assertEqual(len(calls),1)
    f["key"].clear();f["key"].update(original_key)
    f["state"]["signing_keys_digest"]=_digest({f["key"]["kid"]:f["key"]},"sha256")
    body["proof_digest"]="sha256:"+"0"*64
    with test.assertRaises(ValidationError):issuer.issue(combined,actual_operation=operation,evaluated_at=1000,clock_healthy=True)
    test.assertEqual(len(calls),1)  # Invalid input must not reach the private key.
    body.clear();body.update(json.loads(rfc8785.dumps(baseline)))
    for patch in (dict(issuer_id="issuer:other"),dict(evaluated_at=999)):
        body.update(patch)
        with test.assertRaises(ValidationError):issuer.issue(combined,actual_operation=operation,evaluated_at=1000,clock_healthy=True)
        test.assertEqual(len(calls),1)
        body.clear();body.update(json.loads(rfc8785.dumps(baseline)))
    with test.assertRaises(ValidationError):replace(issuer,algorithm="ES256").issue(combined,actual_operation=operation,evaluated_at=1000,clock_healthy=True)
    test.assertEqual(len(calls),1)
    class BadSigner:
        def sign(self,*args,**kwargs):return b"invalid raw signature"
    with test.assertRaises(ValidationError):replace(issuer,signer=BadSigner()).issue(combined,actual_operation=operation,evaluated_at=1000,clock_healthy=True)
    intervene["value"]=True
    with test.assertRaises(ValidationError):issuer.issue(combined,actual_operation=operation,evaluated_at=1000,clock_healthy=True)
    cf["state"]["lease"]["revoked"]=False;intervene["value"]=False
    body["result"]["tightenedConstraints"]["ceilings"][0]["max"]=512
    tightened=evaluate();test.assertTrue(tightened.verified);test.assertFalse(tightened.conditional_consumption)
    test.assertEqual(tightened.reason,"SOFTWARE_REVISED_OPERATION_REQUIRED")
    body["result"]["tightenedConstraints"]["ceilings"][0]["max"]=1024
    cf["state"]["lease"]["revoked"]=True
    test.assertFalse(evaluate().conditional_consumption)
    cf["state"]["lease"]["revoked"]=False
    f["state"]["existing_supervision"]="assisted"
    test.assertFalse(evaluate().conditional_consumption)
    f["state"]["existing_supervision"]="stable"
    original=f["prerequisites"][0]
    f["prerequisites"][0]=replace(original,projection_bytes=rfc8785.dumps(dict(cf["state"]["lease"],id="lease:substituted")))
    test.assertFalse(evaluate().conditional_consumption)
    f["prerequisites"][0]=original
    for kind in ("repair_path","supervision_availability"):
        index=next(i for i,r in enumerate(f["records"]) if r["kind"]==kind)
        f["records"][index]["value"]=False
        if kind=="supervision_availability":
            f["records"][index]["available_supervision_levels"]=[]
            f["state"]["existing_supervision"]="assisted"
        f["refresh"]()
        body["evidence_digest"]=_digest(f["records"],"sha256")
        # A still-true signed availability assertion is not authenticated truth.
        test.assertFalse(evaluate().conditional_consumption)
        body["result"]["repairPathVerified" if kind=="repair_path" else "supervisionAvailable"]=False
        body["result"]["supervision"]="silent_veto"
        for ceiling in body["result"]["tightenedConstraints"]["ceilings"]:ceiling["max"]=0
        unavailable=evaluate();test.assertTrue(unavailable.verified,unavailable.reason);test.assertFalse(unavailable.conditional_consumption)
        test.assertTrue(unavailable.hand_back_required)
        from tests.unit.core._v3_software_stop_checks import check_software_stop
        check_software_stop(test,v,cf,unavailable,operation,checkpoint_inputs[0])
        f["records"][index]["value"]=True
        if kind=="supervision_availability":
            f["records"][index]["available_supervision_levels"]=["assisted","regulated"]
            f["state"]["existing_supervision"]="stable"
        f["refresh"]()
        body.clear();body.update(json.loads(rfc8785.dumps(baseline)))
    old_assessment=dict(f["state"]["assessment"])
    f["state"]["assessment"].update(environmentalCapacity=30,basis_anchor="audit:capacity-loss")
    f["state"]["state_revision"]=2;f["refresh"]()
    capacity_lost=evaluate();test.assertFalse(capacity_lost.conditional_consumption)
    test.assertTrue(capacity_lost.hand_back_required)
    check_software_stop(test,v,cf,capacity_lost,operation,checkpoint_inputs[0])
    f["state"]["assessment"].update(old_assessment);f["state"]["state_revision"]=1;f["refresh"]()
    f["state"]["existing_ceilings"]["effectBytes"]=512;f["state"]["state_revision"]=2;f["refresh"]()
    scope_lost=evaluate();test.assertTrue(scope_lost.hand_back_required);test.assertFalse(scope_lost.conditional_consumption)
    check_software_stop(test,v,cf,scope_lost,operation,checkpoint_inputs[0])
    f["state"]["existing_ceilings"]["effectBytes"]=1024;f["state"]["state_revision"]=1;f["refresh"]()
    # Protected evidence history is carried through the full sealed result.
    f["state"]["restriction_history"]=[dict(kind="impose",anchor="hold:software",sequence=1,occurred_at=999,
        authority="authority:software-hold",cause_anchor="cause:software")]
    f["state"]["state_revision"]=2;f["refresh"]()
    held=evaluate(good);test.assertFalse(held.conditional_consumption)
    cf["state"]["lease"]["revoked"]=True
    denied=evaluate(held);test.assertFalse(denied.conditional_consumption)
    cf["state"]["lease"]["revoked"]=False
    f["state"]["restriction_history"]=[];f["state"]["state_revision"]=3;f["refresh"]()
    from kinetic_trust_library.errors import ValidationError
    with test.assertRaisesRegex(ValidationError,"erase"):evaluate(held)
    with test.assertRaisesRegex(ValidationError,"erase"):evaluate(denied)
    f["state"]["restriction_history"]=[]
    f["key"]["revoked"]=True;f["state"]["signing_keys_digest"]=_digest({f["key"]["kid"]:f["key"]},"sha256")
    test.assertFalse(evaluate().conditional_consumption)
