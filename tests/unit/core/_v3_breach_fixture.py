"""Current breach evidence for a zone that has never had a breach.

Every evaluator needs a repair and an ambient policy. Tests that are about
something else install these. The sources answer for whatever second is asked.
"""
from dataclasses import dataclass, replace
import json


@dataclass
class BreachFreeZone:
    repair: object
    ambient: object
    repair_state: dict
    ambient_state: dict
    ambient_profile: dict
    algorithm: str

    def change_ambient_profile(self, **changes):
        import rfc8785
        from kinetic_trust_library.v3.request_binding import digest_canonical_value
        self.ambient_profile.update(changes)
        self.ambient = replace(self.ambient, profile_bytes=rfc8785.dumps(self.ambient_profile))
        self.ambient_state["profile_digest"] = digest_canonical_value(self.ambient_profile, algorithm=self.algorithm)

    def geometry_input(self, operation, evaluated_at):
        """The Decision Geometry term that binds this zone's current assessment."""
        current = self.ambient.evaluate(actual_operation=operation, evaluated_at=evaluated_at, clock_healthy=True)
        return dict(name="ambient_repair", layer="term", state="modeled", source="urn:test:breach-free-zone",
                    value=current.geometry_value(),
                    evidence_digests=sorted([current.profile_digest, current.frame_digest]))


def breach_free_zone(operation, deployment, *, now=1000, zone="zone:alpha", algorithm="sha256", lifetime=8):
    import rfc8785
    from kinetic_trust_library.v3.demand_operation import digest_demand_operation
    from kinetic_trust_library.v3.request_binding import digest_canonical_value
    from kinetic_trust_library.v3.installed_ambient_repair import AuthenticatedAmbientContext
    from kinetic_trust_library.v3.installed_repair import AuthenticatedRepairContext
    from tests.unit.core.test_v3_installed_ambient import fixture as ambient_fixture
    from tests.unit.core.test_v3_installed_repair import fixture as repair_fixture

    class Current:
        def __init__(self, state, answer):
            self.state, self.answer = state, answer

        def resolve(self, *, evaluated_at, **kwargs):
            return self.answer(rfc8785.dumps(dict(self.state, checked_at=evaluated_at)), b"modeled-" + self.answer.__name__.encode())

    repair, repair_state, _, repair_profile, _ = repair_fixture(operation, deployment, now)
    repair_state.update(breaches=[], zone_id=zone)
    ambient, state, _, profile, _ = ambient_fixture(operation, deployment, now, zone, None)
    for window in state["capacity_windows"]:
        window.update(backlog_positive=False, records=[],
                      backlog_by_class=dict.fromkeys(window["backlog_by_class"], False))
    current = state["current"]
    current.update(prior_stock=0, arrivals=[], prior_stock_by_class=dict.fromkeys(current["prior_stock_by_class"], 0))
    normalizer = json.loads(ambient.normalizer_profile_bytes)
    profile["normalizer"]["digest"] = digest_canonical_value(normalizer, algorithm=algorithm)
    head = algorithm + ":" + "a" * (96 if algorithm == "sha384" else 64)
    state.update(ledger_head=head, window_ledger_head=head)
    for policy, record in ((repair_profile, repair_state), (profile, state)):
        record.update(deployment_digest=digest_canonical_value(deployment, algorithm=algorithm), profile_digest=digest_canonical_value(policy, algorithm=algorithm),
                      operation_digest=digest_demand_operation(operation, algorithm=algorithm),
                      expires_at=now + lifetime)
    return BreachFreeZone(
        replace(repair, algorithm=algorithm, context_source=Current(repair_state, AuthenticatedRepairContext)),
        replace(ambient, algorithm=algorithm, profile_bytes=rfc8785.dumps(profile),
                context_source=Current(state, AuthenticatedAmbientContext)),
        repair_state, state, profile, algorithm)
