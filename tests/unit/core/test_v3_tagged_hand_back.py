"""Tagged hand-back scenarios at the Library boundary.

Channel activity, escrow, retry cadence, acknowledgment, recording and defect
routing belong to the deployment. Each modeled delivery snapshot is supplied
by the authenticated source, including attempts and recipient capacity.
"""
from dataclasses import replace
from hashlib import sha256
from importlib.util import find_spec
import json
from pathlib import Path
import unittest

from kinetic_trust_library.errors import ValidationError
from kinetic_trust_library.v3.demand_supplier import _digest
from kinetic_trust_library.v3.lease import project_lease
from tests.unit.core._v3_hand_back_declaration import DECLARED
from tests.unit.core.test_v3_hand_back import fixture as hand_back
from tests.unit.core.test_v3_installed_management import fixture as management
from tests.unit.core.test_v3_lease import fixture as lease_facts
from tests.unit.core.test_v3_non_clearance import fixture as stop

RAW = (Path(__file__).parents[3] / "spec/proposals/hand-back-v1.json").read_bytes()
VECTORS = {item["id"]: item for item in json.loads(RAW)["vectors"]}


DELIVERY = {
    "HB-01-001": [(True, "available", 1, "delivered")],
    "HB-03-001": [(True, "available", 1, "delivered")],
    "HB-03-002": [(False, "available", i, "parked") for i in (1, 2)],
    "HB-03-003": [(False, "available", 0, "parked")],
    "HB-03-004": [(False, "available", 1, "parked")],
    "HB-16-001": [(True, "exhausted", 1, "parked")],
    "HB-16-002": [(True, "exhausted", 1, "parked")],
    "HB-16-003": [(True, "exhausted", i, "parked") for i in (1, 2, 3)],
    "HB-16-004": [(True, "exhausted", 1, "parked")],
    "HB-16-005": [(True, "exhausted", 1, "parked"), (True, "available", 2, "delivered")],
}


def evaluate(verifier, wire, op, now):
    import rfc8785
    return verifier.evaluate(rfc8785.dumps(wire), actual_operation=op, evaluated_at=now, clock_healthy=True)


@unittest.skipUnless(all(find_spec(n) for n in ("rfc8785", "jsonschema", "cryptography")), "install v3-proofs")
class TaggedHandBackTests(unittest.TestCase):
    def test_tagged_source(self):
        self.assertEqual(sha256(RAW).hexdigest(), "fbf844191d50fba69f8bd65a7ce12582ab4f4dfad70e236d6997c1e74f2ed1dd")

    def test_principal_veto_and_delivery_snapshots(self):
        # Each row specifies authenticated observations and an independent
        # expected state. Even acceptance at a live but saturated address parks.
        for case, history in DELIVERY.items():
            v, state, hb, wire, op, now, _ = stop()
            kind = "Exceeded" if case == "HB-03-001" else "Revoked"
            if kind == "Revoked":
                wire["reason"] = hb["reason"] = "revoked_by_principal"
                hb["stop_origin"] = "principal"
                state["lease"]["revoked"] = True
                state["adverse_stop"].update(kind=kind, reason=wire["reason"],
                    authority=dict(claimant=state["principal"], formation=None))
            if case == "HB-01-001":
                for item in (state, state["lease"], state["intent"], hb, hb["template"], hb["lease"]):
                    item["consequence_class"] = "Logistics"
                digest = _digest(hb["template"], "sha256")
                state["template_digest"] = state["lease"]["template_digest"] = hb["lease"]["template_digest"] = digest
                self.assertTrue(set(VECTORS[case]["expect"]["hand_back_fields_populated"]) <= wire.keys())
            for reachable, capacity, attempts, expected in history:
                with self.subTest(id=VECTORS[case]["id"], attempts=attempts):
                    hb["delivery"].update(channel_reachable=reachable, capacity=capacity, attempts=attempts,
                        accepted_at=now if reachable else None, receipt_ref=f"receipt:{attempts}" if reachable else None)
                    wire.pop("delivery", None)  # derive from evidence, independent of the wire assertion
                    state["adverse_stop"]["hand_back_digest"] = _digest(wire, "sha256")
                    result = evaluate(v, dict(kind=kind, hand_back=wire), op, now)
                    self.assertTrue(result.valid, result.reason)
                    self.assertEqual(result.kind, kind)
                    self.assertFalse(result.action_permitted)
                    self.assertEqual(result.hand_back.delivery_state, expected)
                    self.assertEqual(result.hand_back.delivery_effort_required, expected == "parked")
                    if case == "HB-16-004":
                        wire["delivery"] = dict(state="delivered", attempts=attempts)
                        state["adverse_stop"]["hand_back_digest"] = _digest(wire, "sha256")
                        self.assertFalse(evaluate(v, dict(kind=kind, hand_back=wire), op, now).valid)

    def test_receipt_without_any_attempt_is_not_delivery(self):
        v, state, wire, op, _, now, _ = hand_back()
        state["delivery"].update(channel_reachable=True, accepted_at=now, receipt_ref="receipt:1")
        wire["delivery"]["state"] = "delivered"
        result = evaluate(v, wire, op, now)
        self.assertFalse(result.valid)
        self.assertTrue(result.protocol_error_record_required)
        self.assertTrue(result.defect_route_required)

    def test_hostile_wire(self):
        for case, vector in VECTORS.items():
            if not case.startswith("HB-15-"):
                continue
            with self.subTest(id=case, message=vector["given"]["wire_message"]):
                if case in ("HB-15-002", "HB-15-003"):
                    v, state, wire, op, _, now, _ = hand_back()
                    if case == "HB-15-002":
                        state["template"]["recipient"]["principal"] = "community:declined"
                        state["lease"]["template_digest"] = _digest(state["template"], "sha256")
                    else:
                        state["bundle"]["sections"] = []
                    result = evaluate(v, wire, op, now)
                    self.assertTrue(result.protocol_error_record_required)
                elif case == "HB-15-006":
                    f = management()
                    f["demote"]()
                    f["records"].clear()
                    result = f["v"].evaluate(actual_operation=f["op"], evaluated_at=f["now"], clock_healthy=True)
                    self.assertTrue(result.hand_back_required)
                    self.assertFalse(result.valid)
                    self.assertFalse(result.action_permitted)
                    continue
                elif case in ("HB-15-007", "HB-15-008"):
                    lease, intent, args = lease_facts()
                    intent["consequence_class"] = "Relational"
                    if case == "HB-15-007":
                        lease["consequence_class"] = args["actual_consequence_class"] = "Logistics"
                        with self.assertRaises(ValidationError):
                            project_lease(lease, intent, **args)
                    else:
                        lease["consequence_class"] = args["actual_consequence_class"] = "Relational"
                        args["mutates_relation"] = True
                        lease.update(kind="single-use", nonce="nonce:1", expires_at=None, consumed=True)
                        self.assertEqual(project_lease(lease, intent, **args).reason, "LEASE_CONSUMED")
                    continue
                else:
                    v, state, _, _, op, now, _ = stop()
                    wire = {
                        "HB-15-001": dict(kind="Revoked"),
                        "HB-15-004": dict(kind="Expired", reissue_path="admission:reissue", contest="review:any"),
                        "HB-15-005": dict(kind="Clear", lease=state["lease"], supervision="stable"),
                        "HB-15-009": dict(kind="Clear", lease=state["lease"], supervision="silent_veto"),
                    }[case]
                    if case == "HB-15-004":
                        state["adverse_stop"] = None
                        state["lease"]["expires_at"] = now
                    result = evaluate(v, wire, op, now)
                    self.assertIsNone(result.kind)
                self.assertFalse(result.valid)
                self.assertTrue(result.defect_route_required)
                self.assertFalse(result.action_permitted)

    def test_principal_revocation_and_demotion_cannot_bypass_contest_with_undetermined(self):
        from tests.unit.core.test_v3_hand_back_template import fixture
        v, _, hb, wire, op, now, _ = fixture()
        for reason, origin in (("revoked_by_principal", "principal"), ("demotion", "system")):
            hb["reason"] = wire["reason"] = reason
            hb["stop_origin"] = origin
            wire["recourse"] = dict(kind="contest", ref="review:independent")
            self.assertTrue(evaluate(v.hand_back_verifier, wire, op, now).valid)
            hb["stop_origin"] = "undetermined"
            wire["recourse"] = dict(kind="undetermined", ref="registry:consulted")
            self.assertFalse(evaluate(v.hand_back_verifier, wire, op, now).valid)

    def test_principal_revocation_requires_the_registered_principal_contest_path(self):
        from tests.unit.core.test_v3_hand_back_template import fixture
        v, _, hb, wire, op, now, _ = fixture()
        routes = hb["template"]["recourse"]
        routes["principal"]["ref"] = "review:principal"
        routes["system"]["ref"] = "review:system"
        hb["lease"]["template_digest"] = _digest(hb["template"], "sha256")
        hb["reason"] = wire["reason"] = "revoked_by_principal"
        hb["stop_origin"] = "principal"
        wire["recourse"]["ref"] = "review:principal"
        self.assertTrue(evaluate(v.hand_back_verifier, wire, op, now).valid)
        wire["recourse"]["ref"] = "review:system"
        self.assertFalse(evaluate(v.hand_back_verifier, wire, op, now).valid)
        hb["stop_origin"] = "system"
        result = evaluate(v.hand_back_verifier, wire, op, now)
        self.assertFalse(result.valid)
        self.assertTrue(result.protocol_error_record_required and result.defect_route_required)

    def test_tagged_library_portions(self):
        # The RFC vectors are prose, not wire fixtures. Account for each ID
        # once. The checks below exercise only the Library's decision or
        # verification, not the surrounding process or its side effects.
        deployment = {
            "HB-01-002": "crash consistency of durable stop records and recovery",
            "HB-07-001": "instrumented ordering at actual mutation sites",
            "HB-07-003": "deployment inventory of uninstrumented egress paths",
            "HB-11-004": "enumeration of agent-visible state and responses",
        }
        groups = {
            self.mint: ("01-003", "01-004", "02-002", "02-003"),
            self.lease: ("02-001", "02-004", "05-001", "05-003", "06-003", "07-002"),
            self.expiry: ("04-001", "04-003", "04-004"),
            self.authority: ("05-002", "05-004", "08-004"),
            self.commit: ("06-001", "06-002", "06-004", "07-004"),
            self.environment: ("08-001", "08-002", "08-003"),
            self.history: ("04-002", "09-001", "09-002", "09-003", "09-004", "09-005", "12-005"),
            self.decision: ("10-001", "10-002", "10-003", "10-004"),
            self.bundle: ("11-001", "11-002", "11-003"),
            self.recourse: ("12-001", "12-002", "12-003", "12-004"),
            self.demotion: ("13-001", "13-002", "13-003", "13-004"),
            self.unmanaged: ("14-001", "14-002", "14-003", "14-004", "14-005"),
        }
        assigned = set(DELIVERY) | {k for k in VECTORS if k.startswith("HB-15-")} | set(deployment)
        for check, cases in groups.items():
            for suffix in cases:
                case = "HB-" + suffix
                self.assertNotIn(case, assigned)
                assigned.add(case)
                with self.subTest(id=case, family=VECTORS[case]["family"]):
                    check(suffix, VECTORS[case]["given"])
        self.assertEqual(len(assigned), 73)
        self.assertEqual(assigned, VECTORS.keys())

    def mint(self, case, given):
        import rfc8785
        from tests.unit.core.test_v3_mint_bootstrap import fixture as bootstrap
        from tests.unit.core.test_v3_mint_stop import fixture
        from tests.unit.core.test_v3_hand_back_template import fixture as template

        f = fixture()
        if case == "01-003":
            f["s"]["response"] = dict(kind="Refused", authority="authority:a", request_id="mint:1",
                anchor="audit:reply", responded_at=f["now"], hand_back_digest=_digest(f["w"], "sha256"))
            f["records"]["hand_back"] = rfc8785.dumps(f["w"])
        elif case == "01-004":
            sla = json.loads(f["v"].profile_bytes)["response_sla_seconds"]
            f["s"]["request"]["requested_at"] = f["now"] - sla
        else:
            consequence = given["consequence_class"]
            if case == "02-003":
                v, state, _, _, op, now, _ = template()
                state["consequence_class"] = state["template"]["consequence_class"] = consequence
                del state["template"]["repair"]
                with self.assertRaisesRegex(ValidationError, "template"):
                    v.evaluate(template_digest=_digest(state["template"], "sha256"), actual_operation=op,
                               evaluated_at=now, clock_healthy=True)
            f, b, _ = bootstrap()
            f["s"]["request"]["consequence_class"] = b["s"]["mint_request"]["consequence_class"] = consequence
            b["s"].update(consequence_class=consequence, mutates_relation=consequence == "Relational")

        result = f["v"].evaluate(actual_operation=f["op"], evaluated_at=f["now"], clock_healthy=True)
        self.assertTrue(result.valid, result.reason)
        self.assertFalse(result.action_permitted)
        if case == "01-004":
            self.assertTrue(result.silence_record_required and result.routing_required)
            self.assertEqual(result.attributed_to, "authority:a")
            self.assertEqual(result.route, "channel:requester")
        else:
            self.assertEqual(result.status, "Refused")
            self.assertTrue(result.hand_back.valid)
            if case.startswith("02"):
                self.assertEqual(result.hand_back.construction_origin, "mint-request-fallback")
                self.assertFalse(result.hand_back.clearance_capable)

    def lease(self, case, given):
        from kinetic_trust_library.v3.formation_authority import project_formation_authority
        from tests.unit.core.test_v3_hand_back_template import fixture

        lease, intent, args = lease_facts()
        if case == "02-001":
            v, state, _, _, op, now, _ = fixture()
            digest = _digest(state["template"], "sha256")
            template = v.evaluate(template_digest=digest, actual_operation=op, evaluated_at=now, clock_healthy=True)
            self.assertEqual(template.consequence_class, given["consequence_class"])
            lease["template_digest"] = args["template_digest"] = digest
            lease["subject"] = intent["actor"] = args["actual_actor"] = template.subject
            intent["principal"] = args["principal"] = template.principal
            lease["operation_digest"] = intent["operation_digest"] = args["actual_operation_digest"] = state["operation_digest"]
            intent.update(issued_at=now-2, expires_at=now+1)
            lease.update(issued_at=now-1, expires_at=now-1+1800)
            args["evaluated_at"] = now
            self.assertTrue(project_lease(lease, intent, **args).active)
            lease["expires_at"] += 1
            with self.assertRaises(ValidationError):
                project_lease(lease, intent, **args)
        elif case == "02-004":
            formation = dict(subject="agent:a", relation_id="relation:a", consequence_class="Logistics",
                             template_digest=lease["template_digest"])
            result = project_formation_authority(**formation, principal="person:a", claimant="person:b",
                grant_issued_at=None, evaluated_at=30, formation=dict(formation, counterparty="person:b",
                registered_at=10, formed_at=15, objection_at=15, countersigned_at=None,
                witness_anchor="audit:formation", countersignature_anchor=None))
            self.assertTrue(result.minting_suspended and result.human_classification_required)
            self.assertFalse(result.action_permitted)
        elif case == "05-001":
            # Only the independent mint-time checks are Library-owned.
            self.assertTrue(project_lease(lease, intent, **args).active)
            intent["issued_at"] = lease["issued_at"] - args["principal_token_max_age_seconds"] - 1
            with self.assertRaises(ValidationError):
                project_lease(lease, intent, **args)
        elif case == "05-003":
            self.assertTrue(project_lease(lease, intent, **args).active)
            args["evaluated_at"] = lease["expires_at"]
            self.assertEqual(project_lease(lease, intent, **args).reason, "LEASE_EXPIRED")
        else:
            kind = "Relational" if case == "06-003" else "Logistics"
            lease["consequence_class"] = intent["consequence_class"] = args["actual_consequence_class"] = kind
            if case == "06-003":
                lease["expires_at"] = lease["issued_at"]
            args["mutates_relation"] = True
            with self.assertRaises(ValidationError):
                project_lease(lease, intent, **args)

    def expiry(self, case, given):
        v, state, _, _, op, now, _ = stop()
        state["adverse_stop"] = None
        state["lease"]["expires_at"] = now
        state["consequence_class"] = state["lease"]["consequence_class"] = state["intent"]["consequence_class"] = "Logistics"
        if case == "04-003":
            # This is the time-of-commit check. The product must defer
            # dispatch and record the actual non-execution observation.
            lease, intent, args = lease_facts()
            args["evaluated_at"] = lease["expires_at"] - 1
            self.assertTrue(project_lease(lease, intent, **args).active)
            args["evaluated_at"] += 1
            self.assertFalse(project_lease(lease, intent, **args).active)
        result = evaluate(v, dict(kind="Expired", reissue_path="admission:reissue"), op, now)
        self.assertTrue(result.valid)
        self.assertEqual(result.kind, "Expired")
        self.assertEqual(result.reissue_path, "admission:reissue")
        self.assertIsNone(result.hand_back)
        self.assertFalse(result.action_permitted or result.hysteresis_countable or result.human_handoff_required)

    def authority(self, case, given):
        from tests.unit.core.test_v3_installed_authority_separation import fixture
        f = fixture()
        inventory = f["s"]["inventory"]
        if case == "05-004":
            inventory["measurers"][0]["processes"].extend(inventory["agent_processes"])
        elif case == "08-004":
            self.assertEqual(f["profile"]["zone_class"], given["zone_level"].lower())
            for measurer in inventory["measurers"]:
                measurer["operator_boundary"] = inventory["operator_boundary"]
        f["refresh"]()
        result = f["v"].evaluate(actual_operation=f["op"], decision_digest=f["evidence"],
                                  evaluated_at=f["now"], clock_healthy=True)
        self.assertEqual(result.projection.evidence_grade, "architectural-audit")
        self.assertEqual(result.valid, case == "05-002")
        if case == "05-004":
            self.assertEqual(result.reason, "MEASUREMENT_EXECUTION_PROCESS_OVERLAP")
        if case == "08-004":
            self.assertEqual(result.reason, "NO_EXTERNAL_MEASURER")

    def commit(self, case, given):
        import rfc8785
        from kinetic_trust_library.v3.relational_commit import check_relational_commit
        from tests.unit.core.test_v3_relational_commit import fixture, evaluate as contract
        c = fixture()
        state, nonce = c["s"], c["s"]["nonce"]
        now = c["f"]["now"]
        if case == "06-002":
            nonce["consumed_at"] = now - 1
            self.assertFalse(contract(c).conditional_commit)
            return
        initial = contract(c)
        self.assertTrue(initial.conditional_commit)
        state["checked_at"] = now + 1

        def commit_check():
            return check_relational_commit(initial, rfc8785.dumps(state), actual_operation=c["f"]["op"],
                                           committed_at=now+1, clock_healthy=True)
        if case == "06-001":
            self.assertTrue(commit_check().conditions_match)
            nonce["consumed_at"] = now + 1  # modeled effect in the authority's store
        else:
            nonce["revoked_at"] = now + 1
            self.assertIsNone(nonce["consumed_at"])
        self.assertFalse(commit_check().conditions_match)
        self.assertFalse(commit_check().action_permitted)

    def environment(self, case, given):
        """Exercise signed feed verification, Core restriction and the stop template.

        The adapter authenticates the feed. Its own authenticated inventory
        reports unavailable measurements. No product dispatch takes place.
        """
        import rfc8785
        from cryptography.exceptions import InvalidSignature
        from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
        from kinetic_trust_library.v3.core_projection import project_classified_native_core
        from kinetic_trust_library.v3.installed_environment import AuthenticatedEnvironmentEvidence, InstalledEnvironmentVerifier
        from tests.unit.core.test_v3_egress import fixture as signed_core
        from tests.unit.core.test_v3_hand_back_template import fixture as template

        source = signed_core()["outward"]
        core, context = source.core, source.context
        op = json.loads(context.operation_bytes)
        now = context.evaluated_at
        key = Ed25519PrivateKey.generate()
        public = key.public_key()
        inputs = json.loads(core.environment_assessment.authenticated_body_bytes)
        feed = rfc8785.dumps(dict(body=inputs, expires_at=now if case == "08-003" else now+10))
        signature = key.sign(feed)
        if case == "08-002":
            signature = bytes([signature[0] ^ 1]) + signature[1:]

        class Adapter:
            def verify(self, evidence, *, evaluated_at, **kwargs):
                try:
                    public.verify(evidence[:64], evidence[64:])
                except InvalidSignature:
                    body = {"factors": {}}
                else:
                    record = json.loads(evidence[64:])
                    body = record["body"] if record["expires_at"] > evaluated_at else {"factors": {}}
                return AuthenticatedEnvironmentEvidence(rfc8785.dumps(body), core.environment_assessment.label_set_dependencies)

        verifier = InstalledEnvironmentVerifier(context.deployment_profile_bytes, Adapter(), context.algorithm, context.sensor_config_bytes)
        env = verifier.evaluate(signature + feed, actual_operation=op, evaluated_at=now,
                                evaluated_at_ms=now * 1000, clock_healthy=True)
        result = project_classified_native_core(core.soul_assessment, standing=source.standing, environment=env,
            context=context, demand=core.classified_demand, enclosure=core.enclosure_assessment, boundary=core.boundary_assessment)
        if case == "08-001":
            self.assertTrue(result.capacity.capacity_known)
            self.assertEqual(result.capacity.relation, "below")
        else:
            self.assertFalse(result.capacity.capacity_known)
            self.assertEqual(result.capacity.relation, "above")
            # Deployment would resolve the actual stop. Verify that resolution
            # independently for this operation, subject and measurement zone.
            deployment = dict(json.loads(context.deployment_profile_bytes), hand_back=DECLARED)
            v, _, hs, wire, _, _, _ = template(op, deployment, now, json.loads(source.assertion_metadata_bytes)["zone"])
            hs["reason"] = wire["reason"] = "exceeded_permit_condition"
            stopped = evaluate(v.hand_back_verifier, wire, op, now)
            self.assertTrue(stopped.valid)
            self.assertFalse(stopped.action_permitted)

    def history(self, case, given):
        from kinetic_trust_library.v3.hand_back_hysteresis import project_hysteresis
        from tests.unit.core.test_v3_hand_back_hysteresis import event, profile
        if case == "09-005":
            import rfc8785
            from tests.unit.core.test_v3_relational_reissue import fixture
            v, state, lease, op, now, _ = fixture()
            state["stops"][0]["record"] = None
            result = v.evaluate(rfc8785.dumps(lease), actual_operation=op, evaluated_at=now, clock_healthy=True)
            self.assertFalse(result.eligible)
            self.assertEqual(result.reason, "RELATIONAL_RECONCILIATION_REQUIRED")
            return
        policy = profile()
        kind = given.get("consequence_class", "Coordination")
        entries = [event(1)]
        if case == "04-002":
            entries = [event(i, variant="Expired", outcome=None) for i in range(1, 9)]
        elif case == "09-002":
            entries = [event(1, outcome="overturned"), event(2)]
            digest = "sha256:" + "a"*64
            entries[1].update(causing_attestation_digest=digest, false_attestation_finding=dict(
                record_id="finding:a", sequence=22, found_at=980, attestation_digest=digest))
        elif case == "09-003":
            entries = [event(i, variant="Revoked", outcome="overturned") for i in (1, 2)]
        elif case == "09-004":
            entries = [dict(event(i), consequence_class=kind) for i in range(1, 9)]
        result = project_hysteresis(policy, entries, subject="agent:a", consequence_class=kind,
            issued_at=1000, current_sequence=100, as_of=1000, ledger_head_sequence=100)
        limits = policy["classes"][kind]
        if case == "09-004":
            self.assertEqual(result.delay_seconds, limits["cap_seconds"])
        elif case in ("09-001", "12-005"):
            self.assertEqual(result.prior_adverse_count, 1)
            self.assertEqual(result.reissue_not_before, 1000 + limits["minimum_seconds"] + limits["increment_seconds"])
            self.assertFalse(result.expungement_required)
        else:
            self.assertEqual(result.prior_adverse_count, 0)
            self.assertEqual(result.delay_seconds, limits["minimum_seconds"])
            if case == "09-002":
                self.assertEqual(result.expungement_required, ("event:1", "event:2"))
            if case == "09-003":
                self.assertEqual(result.revoker_accountability_required, (("person:revoker", kind),))

    def decision(self, case, given):
        from tests.unit.core.test_v3_relational_decision import fixture, evaluate as decide
        if case == "10-003":
            from kinetic_trust_library.v3.decision_review import project_decision_review
            from tests.unit.core.test_v3_decision_review import event, profile
            policy = profile()
            entries = [event(i+1, same_time=True) for i in range(policy["uniform_approval_threshold"])]
            result = project_decision_review(policy, entries, decided_by="person:decider",
                                             evaluated_at=1000, ledger_head_sequence=100)
            self.assertTrue(result.rubber_stamp_finding)
            self.assertFalse(result.review_current)
            return
        f = fixture()
        if case == "10-004":
            f["s"]["principal"]["liability_signed_by"] = f["op"]["actor"]
            self.assertFalse(decide(f).gate_satisfied)
            return
        result = decide(f)
        self.assertTrue(result.gate_satisfied)
        self.assertEqual(result.decided_by, "person:decider")
        self.assertFalse(result.action_permitted)
        if case == "10-002":
            f["s"]["run"]["cases"][0]["review_kind"] = "acknowledgment"
            self.assertFalse(decide(f).gate_satisfied)

    def bundle(self, case, given):
        if case == "11-003":
            from tests.unit.core.test_v3_counterparty_hand_back import fixture
            f = fixture()
            result = evaluate(f["v"], f["wire"], f["op"], f["now"])
            self.assertTrue(result.valid and result.primary.valid)
            self.assertEqual(result.recipient_endpoint, "channel:counterparty")
            f["limited"]["work_product"] = "private draft"
            f["refresh"]()
            with self.assertRaisesRegex(ValidationError, "counterparty context"):
                evaluate(f["v"], f["wire"], f["op"], f["now"])
            return
        v, state, wire, op, _, now, _ = hand_back()
        self.assertTrue(evaluate(v, wire, op, now).valid)
        if case == "11-001":
            for section in ("action", "lease_history", "environment_attestations", "work_product"):
                state["bundle"]["sections"].remove(section)
                self.assertFalse(evaluate(v, wire, op, now).valid)
                state["bundle"]["sections"].append(section)
        else:
            state["bundle"]["agent_can_read"] = True
            self.assertFalse(evaluate(v, wire, op, now).valid)

    def recourse(self, case, given):
        from tests.unit.core.test_v3_hand_back_template import fixture
        v, _, hb, wire, op, now, _ = fixture()
        if case == "12-002":
            hb.update(stop_origin="sovereign", sovereign_authority="community:a")
            wire["reason"] = hb["reason"] = "exceeded_soul"
            wire["recourse"] = dict(kind="closed_by_authority", ref="sovereign:protocol")
        elif case == "12-003":
            hb["stop_origin"] = "undetermined"
            wire["recourse"] = dict(kind="undetermined", ref="registry:consulted")
        elif case == "12-004":
            hb["template"]["recourse"]["system"]["owner"] = hb["operator_affiliates"][0]
            hb["lease"]["template_digest"] = _digest(hb["template"], "sha256")
        verifier = v.hand_back_verifier
        self.assertEqual(evaluate(verifier, wire, op, now).valid, case != "12-004")
        if case != "12-004":
            wire["recourse"]["ref"] = "unregistered:route"
            self.assertFalse(evaluate(verifier, wire, op, now).valid)

    def demotion(self, case, given):
        f = management()
        f["demote"]()
        def inspect(**kwargs):
            return f["v"].evaluate(actual_operation=f["op"], evaluated_at=f["now"], clock_healthy=True, **kwargs)
        current = inspect()
        self.assertTrue(current.valid and current.management.ever_managed)
        self.assertEqual(current.management.regime, "unmanaged")
        self.assertEqual(current.management.final_hand_back_digest, _digest(f["w"], "sha256"))
        self.assertTrue(current.hand_backs[0].valid)
        self.assertFalse(current.action_permitted)
        if case == "13-002":
            f["s"].update(history=[], event_count=0)
            f["records"].clear()
            with self.assertRaises(ValidationError):
                inspect(previous_assessment=current)
        elif case == "13-003":
            # A contested demotion cannot be represented as reinstatement.
            f["s"]["regime"] = "managed"
            with self.assertRaises(ValidationError):
                inspect()
        elif case == "13-004":
            history = json.loads(current.authenticated_state_bytes)["history"]
            self.assertEqual([e["kind"] for e in history], ["admitted", "demoted"])
            self.assertEqual(history[1]["hand_back_digest"], current.management.final_hand_back_digest)

    def unmanaged(self, case, given):
        import rfc8785
        f = management()
        if case in ("14-003", "14-004"):
            f["profile"].update(hostile_facing=True, wire_silence=True)
            f["s"]["profile_digest"] = _digest(f["profile"], "sha256")
            f["v"] = replace(f["v"], profile_bytes=rfc8785.dumps(f["profile"]))
        if case == "14-004":
            f["s"]["request_kind"] = "admission"
        probes = (None, b"expired", b"malformed", b"one-field-missing") if case in ("14-002", "14-003") else (None,)
        if case == "14-005":
            probes = (None,)*4
        for credential in probes:
            f["s"]["credential_digest"] = None if credential is None else "sha256:" + sha256(credential).hexdigest()
            result = f["v"].evaluate(actual_operation=f["op"], evaluated_at=f["now"], clock_healthy=True,
                                      credential_bytes=credential)
            self.assertTrue(result.valid)
            self.assertEqual(result.management.regime, "unmanaged")
            self.assertFalse(result.action_permitted or result.hand_back_required)
            response = result.public_response
            if case == "14-003":
                self.assertIsNone(response.status)
                self.assertIsNone(response.body_bytes)
            else:
                self.assertEqual(response.status, 401)
                self.assertEqual(response.code, "NO_TRUST_RELATION")
                self.assertEqual(response.body_bytes, b'{"admission_endpoint":"channel:admission"}')
