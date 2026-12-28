"""Explicit test-only augmentation of older draft component declarations.

The retained proposal fixtures predate mandatory category declarations, and they
declare a feed for one of their six signals. These labels describe the modeled
BMC predicate and these feeds the modeled sensors; production never fills defaults.
"""
def declare_sources(profile):
    profile.setdefault('label_sets',{})['body.hardware.bmc_reachable']={'labels':['reachable','unreachable']}
    feeds=profile.setdefault('feeds',{})
    declared={signal for feed in feeds.values() for signal in feed['populates']}
    for factor in profile['risk_factors'].values():
        for signal in factor['signals']:
            if signal not in declared:feeds['modeled-'+signal.replace('.','-').replace('_','-')]={'populates':[signal]}
    return profile


def modeled_factors(risk_factors,stress=0):
    """Every signal reads its factor's stress, so each named method totals to it."""
    return {name:{'signals':dict.fromkeys(config['signals'],stress.get(name,0) if type(stress) is dict else stress)}
            for name,config in risk_factors.items()}


def rebind_valid_supplier(vectors):
    """Re-sign only the modeled valid case under the declared public test key.

    A declaration edit invalidates original evidence; retain the original file
    and all invalid-signature cases. This is never a production signer.
    """
    import base64,rfc8785
    from cryptography.hazmat.primitives.asymmetric import ec,utils
    from cryptography.hazmat.primitives import hashes
    from kinetic_trust_library.v3.request_binding import digest_canonical_value
    case=next(c for c in vectors['cases'] if c['id']=='valid-value')
    case['payload']['declaration_digest']=digest_canonical_value(vectors['deployment_profile'], algorithm='sha256')
    def encode(b):return base64.urlsafe_b64encode(b).rstrip(b'=')
    head=case['jws'].split('.')[0].encode();body=encode(rfc8785.dumps(case['payload']))
    r,s=utils.decode_dss_signature(ec.derive_private_key(10,ec.SECP256R1()).sign(head+b'.'+body,ec.ECDSA(hashes.SHA256())))
    case['jws']=(head+b'.'+body+b'.'+encode(r.to_bytes(32,'big')+s.to_bytes(32,'big'))).decode()


def complete_core_declaration(profile,operation):
    """Explicit test declaration for an installed Core operation, not defaults."""
    declare_sources(profile)
    profile['boundary']=dict(resources=[operation['resource']],entitled_subjects=['guarantor'],affected_outside=[],
        jurisdictions=['fixture jurisdiction'],authority_limits=['fixture operation only'])
    return profile


def fixture_boundary(profile,operation,now,*,zone='zone:alpha',parent_zone=None,subject_class='guarantor'):
    """Model current boundary authority separately from the declaration."""
    import rfc8785,copy
    from kinetic_trust_library.v3.boundary import InstalledBoundaryVerifier,AuthenticatedBoundaryContext
    from kinetic_trust_library.v3.request_binding import digest_canonical_value
    from kinetic_trust_library.v3.demand_operation import digest_demand_operation
    raw=rfc8785.dumps(profile);parent=None
    if parent_zone is not None:
        parent=copy.deepcopy(profile);parent['profile_id']='fixture-enclosing-deployment'
    state=dict(deployment_digest=digest_canonical_value(profile, algorithm='sha256'),operation_digest=digest_demand_operation(operation,algorithm='sha256'),
        enclosing_deployment_digest=None if parent is None else digest_canonical_value(parent, algorithm='sha256'),checked_at=now,expires_at=now+10,
        zone_id=zone,enclosure_zone=parent_zone,topology_epoch=5,subject=operation['actor'],subject_class=subject_class,
        resource=operation['resource'],affected_outside_classes=[],authority_within_limits=True,
        resolved_resources={operation['resource']:[operation['resource']]},
        enclosing_resolved_resources=None if parent is None else {operation['resource']:[operation['resource']]})
    class Source:
        def resolve(self,**kwargs):return AuthenticatedBoundaryContext(rfc8785.dumps(state),b'modeled current fixture boundary authority')
    return InstalledBoundaryVerifier(raw,Source(),'sha256',None if parent is None else rfc8785.dumps(parent)).evaluate(
        actual_operation=operation,evaluated_at=now,clock_healthy=True)
