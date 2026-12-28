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


def _attested(signal, profile):
    """Tell whether the modeled source must normalize this signal itself."""
    rule = profile.get('normalization', {}).get(signal)
    return signal in profile.get('label_sets', {}) or rule is not None and rule['method'] != 'min-max'


def _source_range(signal, profile):
    rule = profile.get('normalization', {}).get(signal, {})
    return rule.get('parameters', {}).get('source_range', [0, 1])


def _populating(signal, profile):
    return [name for name, feed in profile.get('feeds', {}).items() if signal in feed['populates']]


def sensor_configurations(profile, change=None):
    """Configure every declared feed of the five factors, polled each second."""
    import rfc8785
    configurations = []
    for factor, declared in profile['risk_factors'].items():
        signals, aggregation, feeds, slots = declared['signals'], declared['aggregation'], [], []
        for signal, weight in zip(signals, aggregation.get('parameters', {}).get('weights', [1] * len(signals))):
            for name in _populating(signal, profile):
                low, high = _source_range(signal, profile)
                feeds.append(dict(
                    id=name, source='https://sensors.example/' + name, enabled=True, refresh_interval_ms=1000,
                    **{key: value for key, value in profile['feeds'][name].items() if key != 'populates'},
                    **{} if _attested(signal, profile) else {'normalization': {'min': low, 'max': high}}))
            slots.append(dict(id=signal, weight=weight, alternatives=_populating(signal, profile)))
        configurations.append(dict(dimension=factor, feeds=feeds, aggregation=aggregation['method'], aggregation_slots=slots))
    if change is not None:
        change({configuration['dimension']: configuration for configuration in configurations})
    return tuple(rfc8785.dumps(configuration) for configuration in configurations)


def modeled_factors(profile, stress=0, *, at_ms):
    """Every feed reports its factor's stress on its own scale, so each method totals to it.

    A stress of None is an answer without a value.
    """
    from decimal import Decimal
    factors = {}
    for factor, declared in profile['risk_factors'].items():
        level, signals = stress.get(factor, 0) if type(stress) is dict else stress, {}
        for signal in declared['signals']:
            low, high = (Decimal(str(bound)) for bound in _source_range(signal, profile))
            if _attested(signal, profile):
                value = {'normalized': level}
            else:
                value = {'raw': None if level is None else float(low + Decimal(str(level)) * (high - low))}
            names = _populating(signal, profile)
            signals[signal] = dict(coverage_complete=True, denominator=1, equivalent_backups=names[1:], readings={
                name: dict(value, observation_id=':'.join((factor, signal, name)), observed_at_ms=at_ms,
                           authenticated=True, new_response=True, independence_confirmed=True) for name in names})
        factors[factor] = {'signals': signals}
    return factors


class ModeledSensors:
    """A source whose feeds all answer now. Tests edit what it returns through change."""
    absent = False

    def __init__(self, profile, stress=0, change=None):
        self.profile, self.stress = profile, stress
        if change is not None:
            self.change = change

    def change(self, factors):
        pass

    def verify(self, evidence, *, evaluated_at_ms, **kwargs):
        import rfc8785
        from kinetic_trust_library.v3.installed_environment import AuthenticatedEnvironmentEvidence
        factors = {} if self.absent else modeled_factors(self.profile, self.stress, at_ms=evaluated_at_ms)
        self.change(factors)
        used = {signal for declared in self.profile['risk_factors'].values() for signal in declared['signals']}
        return AuthenticatedEnvironmentEvidence(
            rfc8785.dumps({'factors': factors}), tuple(sorted(used & set(self.profile.get('label_sets', {})))))


def read_sensors(profile, operation, now, source=0, *, algorithm='sha256', evidence=b'modeled sensors', **policies):
    """Assess the modeled environment at one second, from a stress level or a source."""
    import rfc8785
    from kinetic_trust_library.v3.installed_environment import InstalledEnvironmentVerifier
    adapter = source if hasattr(source, 'verify') else ModeledSensors(profile, source)
    return InstalledEnvironmentVerifier(
        rfc8785.dumps(profile), adapter, algorithm, sensor_configurations(profile), **policies,
    ).evaluate(evidence, actual_operation=operation, evaluated_at=now, evaluated_at_ms=now * 1000, clock_healthy=True)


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
