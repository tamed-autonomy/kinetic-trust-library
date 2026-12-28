"""Modeled sponsorship of a first trajectory record, never a real bond."""
import json


def genesis_bond(record, *, now, algorithm="sha256", **terms):
    """Return an installed sponsorship policy and the bond evidence for one birth.

    ``terms`` replace fields of the modeled bond.
    """
    import rfc8785
    from kinetic_trust_library.v3._readiness_crypto import digest_bytes
    from kinetic_trust_library.v3.demand_supplier import _digest
    from kinetic_trust_library.v3.sponsorship_repair import AuthenticatedSponsorshipContext, InstalledSponsorshipRepairVerifier
    from kinetic_trust_library.v3.trajectory import _seconds
    from tests.unit.core.test_v3_sponsorship_repair import fixture
    _, state, context, bond, body, profile = fixture()
    born = int(_seconds(record["timestamp"]))
    deployment = dict(profile_id="genesis-sponsorship-test", version=1)
    body.update(subject=record["agent_id"], start_time=born, end_time=born + 10, **terms)
    context.update(subject=record["agent_id"], deployment_digest=_digest(deployment, algorithm),
                   sponsorship_repair_profile_digest=_digest(profile, algorithm))
    state.update(
        deployment_digest=context["deployment_digest"], profile_digest=context["sponsorship_repair_profile_digest"],
        context_digest=_digest(context, algorithm), body_digest=_digest(body, algorithm),
        instrument_digest=digest_bytes(bond, 3 if algorithm == "sha384" else 2), subject=record["agent_id"],
        zone_id=record["zone_id"], opened_at=born, checked_at=now, expires_at=now + 7)

    class Source:
        def resolve(self, **kwargs):
            return AuthenticatedSponsorshipContext(rfc8785.dumps(state), rfc8785.dumps(body), b"modeled bond")
    policy = InstalledSponsorshipRepairVerifier(
        rfc8785.dumps(deployment), rfc8785.dumps(profile), Source(), algorithm, record["zone_id"])
    return policy, bond, rfc8785.dumps(context), _digest(json.loads(policy.profile_bytes), algorithm)
