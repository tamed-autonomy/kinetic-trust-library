"""Modeled inventory of what one sponsor owes, never a real registry."""


def obligation(violations=(), *, bond_id="bond:1", stake=8.7, intrinsic=0, depth=1, opened_at=100, expires_at=900,
               violated=None, penalty_rate=2, **changes):
    """Return one owned bond as its registry would write it."""
    violations = [dict(dict(anchor=f"finding:{index}", severity="MODERATE", occurred_at=500, after_closure=False), **item)
                  for index, item in enumerate(violations)]
    capital = dict(bond_id=bond_id, stake_amount=stake, intrinsic_base=intrinsic, depth=depth, opened_at=opened_at,
                   expires_at=expires_at, without_cause_terminated=False, for_cause_state="none",
                   transferred_residual=None, previously_closed=False,
                   violated=any(not item["after_closure"] for item in violations) if violated is None else violated)
    return dict(capital=dict(capital, **changes), penalty_rate=penalty_rate, violations=violations)


def obligations_policy(obligations, *, deployment, zone, algorithm="sha256", lifetime=100, change=None):
    """Return the installed policy over a complete modeled inventory."""
    import rfc8785
    from kinetic_trust_library.v3 import api
    from kinetic_trust_library.v3.demand_operation import digest_demand_operation
    from kinetic_trust_library.v3.demand_supplier import _digest
    from kinetic_trust_library.v3.trust_proof_json import _parse_jcs_object
    profile = dict(id="urn:test:sponsor-obligations", version=1, zone=zone, formula="severity-liable-amount-rate-v1")

    class Registry:
        def resolve(self, *, operation_bytes, evaluated_at, **kwargs):
            operation = _parse_jcs_object(operation_bytes)
            state = dict(
                deployment_digest=_digest(deployment, algorithm), profile_digest=_digest(profile, algorithm),
                operation_digest=digest_demand_operation(operation, algorithm=algorithm), sponsor=operation["actor"],
                checked_at=evaluated_at, expires_at=evaluated_at + lifetime, obligations=list(obligations))
            if change is not None:
                change(state)
            return api.AuthenticatedSponsorObligations(rfc8785.dumps(state), b"modeled-complete-inventory")
    return api.InstalledSponsorObligationsVerifier(
        rfc8785.dumps(deployment), rfc8785.dumps(profile), Registry(), algorithm)
