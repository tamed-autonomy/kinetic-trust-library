"""Modeled breach inventory of a bond's accountable root at its opening, never a real registry."""


def breach_policy(body, *, deployment, zone, algorithm="sha256", breaches=0):
    """Return the installed policy for one bond and the digest that a root context selects it by."""
    import rfc8785
    from kinetic_trust_library.v3._readiness_crypto import digest_bytes
    from kinetic_trust_library.v3.demand_supplier import _digest
    from kinetic_trust_library.v3.installed_repair import HARD_ENTRIES
    from kinetic_trust_library.v3.sponsorship_repair import AuthenticatedSponsorshipContext, InstalledSponsorshipRepairVerifier
    from kinetic_trust_library.v3.trust_proof_json import _parse_jcs_object
    profile = dict(id="urn:test:sponsorship-breaches", version=1, aggregate_count_limit=1, entry_classes={
        name: dict(hard=True, count_limit=1, declared_capacity=4, act_of="actor") for name in HARD_ENTRIES})
    counts = dict.fromkeys(profile["entry_classes"], 0)
    counts["act-outside-decision"] = breaches

    class Registry:
        def resolve(self, *, instrument_bytes, context_bytes, evaluated_at, **kwargs):
            state = dict(
                deployment_digest=_digest(deployment, algorithm), profile_digest=_digest(profile, algorithm),
                context_digest=_digest(_parse_jcs_object(context_bytes), algorithm), body_digest=_digest(body, algorithm),
                instrument_digest=digest_bytes(instrument_bytes, 3 if algorithm == "sha384" else 2),
                root=body["root_person"], subject=body["subject"], bond_id=body["id"], opened_at=body["start_time"],
                checked_at=evaluated_at, expires_at=evaluated_at + 100, zone_id=zone, opening_anchor_verified=True,
                counts=counts, blocked_classes=[], aggregate_blocked=False, hard_blocked=False)
            return AuthenticatedSponsorshipContext(rfc8785.dumps(state), rfc8785.dumps(body), b"modeled-breach-inventory")
    policy = InstalledSponsorshipRepairVerifier(
        rfc8785.dumps(deployment), rfc8785.dumps(profile), Registry(), algorithm, zone)
    return policy, _digest(profile, algorithm)
