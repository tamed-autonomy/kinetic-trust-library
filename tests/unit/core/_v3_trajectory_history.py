"""A signed history of any length, its registry and what a deployment installs."""
from copy import deepcopy
from datetime import datetime, timedelta, timezone
import json
from pathlib import Path

NOW = 1830000000
BORN = datetime(2026, 9, 6, 12, tzinfo=timezone.utc)


def text(moment):
    return moment.astimezone(timezone.utc).isoformat().replace("+00:00", "Z")


class History:
    """Records of one agent, one second apart unless a test says otherwise.

    ``edit`` changes a finished record and signs it and every later one again,
    so a test can show that good signatures alone are not enough.
    """

    def __init__(self, length=4, *, level=2):
        from kinetic_trust_library.v3 import _trajectory_reference as t
        from tests.unit.core._v3_declaration_fixture import declare_sources
        from tests.unit.core.test_v3_tagged_trajectory_lifecycle import Chain
        self.t, self.level = t, level
        self.signing = Chain(level)
        proposal = Path(__file__).parents[3] / "spec/proposals/demand-supplier-v1.json"
        self.profile = declare_sources(json.loads(proposal.read_text())["deployment_profile"])
        self.context = self.signing.context
        self.context["trusted_profile_digest"] = t.digest(self.profile, level)
        self.records = [deepcopy(self.signing.genesis)]
        self.records[0]["current_state"]["tier"] = "hibernation"
        for sequence in range(1, length):
            record = deepcopy(self.signing.next)
            record.update(record_id=f"record-{sequence}", sequence=sequence, timestamp=text(BORN + timedelta(seconds=sequence)))
            record["current_state"]["tier"] = "hibernation"
            self.records.append(record)
        self.advancements, self.migration, self.checkpoint = [], None, None
        self.sponsored = self.available = True
        self.profiles = [self.profile]
        self.contexts = [dict(from_sequence=0, trusted_level=level, trusted_profile_digest=self.context["trusted_profile_digest"])]
        self.state = {}
        self.limits = self.floors = None
        self.sign()

    def sign(self, start=0):
        """Link and sign the records from this one on."""
        for index in range(start, len(self.records)):
            record = self.records[index]
            record["oracle_attestation"]["attestation_time"] = record["timestamp"]
            context = [one for one in self.contexts if one["from_sequence"] <= record["sequence"]][-1]
            record.update(conformance_level=context["trusted_level"], evaluation_profile_digest=context["trusted_profile_digest"])
            if index:
                record["previous_hash"] = self.records[index - 1]["record_hash"]
                record["previous_state"] = deepcopy(self.records[index - 1]["current_state"])
            self.signing.seal(record)

    def rename(self, agent):
        """Give the agent another identifier, in its key, its records and what is expected."""
        self.context["expected_agent"] = self.signing.keys["agent"]["subject"] = agent
        for record in self.records:
            record["agent_id"] = agent
        self.sign()
        return self

    def edit(self, index, change):
        change(self.records[index])
        self.sign(index)
        return self

    def verifier(self):
        from kinetic_trust_library.v3.trajectory import InstalledTrajectoryVerifier
        from kinetic_trust_library.v3.trajectory_chain import InstalledTrajectoryChainVerifier
        from tests.unit.core._v3_genesis_bond import genesis_bond
        policy, self.bond, self.bond_context, selected = genesis_bond(
            self.records[0], now=NOW, algorithm="sha384" if self.level == 3 else "sha256")
        context, options = dict(self.context), {}
        context.pop("sponsorship_repair_profile_digest", None)
        if self.sponsored:
            context["sponsorship_repair_profile_digest"] = selected
            options["sponsorship_repair_verifier"] = policy
        if self.floors is not None:
            context["advancement_profile_digest"] = self.t.digest(self.floors, self.level)
            options["advancement_profile_bytes"] = self.t.canonical(self.floors)
        if self.limits is not None:
            options["continuity_profile_bytes"] = self.t.canonical(self.limits)
        self.expected = context
        return InstalledTrajectoryChainVerifier(
            InstalledTrajectoryVerifier(self.t.canonical(context), self, **options), self)

    def resolve(self, **kwargs):
        raise AssertionError("a chain check does not ask for a single record's context")

    def resolve_history(self, *, expected_context_bytes, checked_at):
        from kinetic_trust_library.v3.trajectory import AuthenticatedGenesisSponsorship, TrajectoryStateUnavailable
        from kinetic_trust_library.v3.trajectory_chain import AuthenticatedTrajectoryHistory
        if not self.available:
            raise TrajectoryStateUnavailable()
        state = dict(checked_at=checked_at, context=self.expected, head=self.t.head_binding(self.records[-1]),
                     contexts=self.contexts, advancements=self.advancements, migration=self.migration, checkpoint=self.checkpoint)
        state.update(self.state)
        sponsorship = AuthenticatedGenesisSponsorship(
            self.records[0]["record_hash"], self.bond, self.bond_context, sponsor_ial=3, sponsor_commitments=())
        return AuthenticatedTrajectoryHistory(
            self.t.canonical(state), self.t.canonical(self.signing.keys), b"modeled registry snapshot",
            tuple(self.t.canonical(profile) for profile in self.profiles), sponsorship if self.sponsored else None)

    def verify(self, records=None, *, healthy=True, now=NOW):
        records = self.records if records is None else records
        return self.verifier().verify(tuple(self.t.canonical(record) for record in records), now=now, clock_healthy=healthy)

    def migrate(self, **state):
        """Begin this history from an approved migration instead of a sponsored birth."""
        born = self.records[0]
        for record in self.records:
            record["current_state"].update(state)
        born["evaluation_profile_digest"] = self.context["trusted_profile_digest"]
        self.signing.genesis = born
        token = self.signing.sign(self.signing.checkpoint(), "migration")
        digest = self.t.digest_bytes(token.encode(), self.level)
        born["migration_checkpoint"] = digest
        self.migration = dict(token=token, checkpoint_digest=digest, approved_state=deepcopy(born["current_state"]),
                              activated_at="2026-09-06T12:00:01Z")
        self.sponsored = False
        self.sign()
        return self

    def step(self, index, generation, *, days, **evidence):
        """Move the agent up at this record, so many days after the generation began."""
        from tests.unit.core.test_v3_generation_rules import lineage, moment
        started = self.records[0]["timestamp"]
        for one in self.advancements:
            started = one["as_of"]
        at = text(moment(started) + timedelta(days=days))
        for later, record in enumerate(self.records[index:]):
            record["timestamp"] = text(moment(at) + timedelta(seconds=later))
            record["current_state"].update(generation=generation, lineage=lineage(generation))
        self.floors = dict(id="urn:test:advancement", version=1, formula="generation-advancement-v1", minimum_resilience=[1] * 7)
        self.advancements.append({**dict(generation=generation - 1, started_at=started, as_of=at,
                                         resilience_score=1, critical_violations=0), **evidence})
        self.sign()
        return self




__all__ = ["NOW", "BORN", "History", "text"]
