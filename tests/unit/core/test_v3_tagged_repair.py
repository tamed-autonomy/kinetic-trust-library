"""KTP-REPAIR v3.0.0 semantic cases. Anchors, actors, history and provider facts are modeled."""

from dataclasses import replace
from decimal import Decimal
from fractions import Fraction
from hashlib import sha256
from importlib.util import find_spec
import json
from pathlib import Path
import unittest

from kinetic_trust_library.errors import ValidationError
from kinetic_trust_library.v3.ambient_repair import project_ambient_window, reference_criticality_valid
from kinetic_trust_library.v3.demand_operation import digest_demand_operation
from kinetic_trust_library.v3.demand_supplier import _digest
from kinetic_trust_library.v3.earned_repair import EarnedRepairAct, project_earned_ceiling
from kinetic_trust_library.v3.repair import nonattendance_breach_lineages, project_reentry
from kinetic_trust_library.v3.repair_capacity import RepairCapacityRecord, RepairCapacityWindow, project_repair_capacity
from kinetic_trust_library.v3.repair_recovery import RecoveryWindow, project_recovery
from tests.unit.core.test_v3_installed_repair import fixture
from tests.unit.core.test_v3_repair import facts
from tests.unit.core.test_v3_sponsorship_repair import fixture as sponsorship

RAW = (Path(__file__).parents[3] / "spec/proposals/breach-reconciliation-v1.json").read_bytes()
VECTORS = json.loads(RAW)["vectors"]


def repair_assessment(case, g):
    """Translate shorthand to independently supplied complete inventory facts.

    Unspecified checks pass under the vector preamble. Only BR36 tests an
    omitted acknowledgment. Never fill a missing acknowledgment in production.
    """
    import rfc8785

    v, state, op, profile, _ = fixture()
    op["actor"] = g.get("actor", op["actor"])
    state.update(actor=op["actor"], operation_digest=digest_demand_operation(op, algorithm="sha256"),
                 zone_id=g["zone_id"], lineage=g.get("lineage", state["lineage"]))
    policy = g["profile"]
    entry = state["breaches"][0]
    declaration = profile["entry_classes"][entry["entry_class"]]
    declaration.update(delta=policy["delta"]["hard"], unrepaired_raise=policy.get("deltaRaiseOnUnrepaired", .15))
    if not policy["routePublished"]:
        profile["route"] = ""
    for declared in policy.get("declaredEntryClasses", []):
        profile["entry_classes"][declared["name"]] = dict(declaration, act_of=declared["actOf"])
    v = replace(v, profile_bytes=rfc8785.dumps(profile))
    state["profile_digest"] = _digest(profile, "sha256")
    if "breach" not in g:
        state["breaches"] = []  # BR40's containment is the zone's act.
    else:
        breach = g["breach"]
        accountable = "terminator:a-root"
        affected = "authority:zone" if breach.get("affected") == "zone" else "terminator:b-root"
        parties = [accountable, affected]
        if g.get("actorEnded"):
            parties.append("sponsor:s")
        entry.update(standing_at_breach=breach["standingAtBreach"], breach_anchor=breach["anchor"],
                     previous_delta=breach.get("priorBreachOnLineage", {}).get("deltaApplied", 0),
                     required_parties=parties, breaching_terminator=accountable)
        record = g.get("reconciliation")
        if record is None:
            entry["record_facts"] = None
        else:
            verifier = record["verifier"]
            independent = verifier["independent"] and verifier.get("independentOfGoverningAuthority", True)
            harm = record.get("residual_harm")
            if harm == "as declared by affected: none declared":
                harm = "undeclared"
            current = record["anchored"] and record.get("anchorVerifiesUnderCurrentProfile", True)
            entry["record_facts"].update(
                {k: entry[k] for k in ("standing_at_breach", "breach_anchor", "previous_delta",
                                       "required_parties", "breaching_terminator")},
                record_breach_anchor=record["breach_anchor"], record_parties=record["parties"],
                verifier=verifier["party"], independent_of=parties if independent else [],
                acknowledged_by=record.get("acknowledged_by", None if case == "BR36" else accountable),
                residual_harm=harm, current_anchor_verified=current,
                declined_parties=[affected] if record.get("affectedDeclined") else [],
                route_followed=record.get("route_followed", False), open_to=record.get("open_to", []),
                declared_delta=declaration["delta"], declared_unrepaired_raise=declaration["unrepaired_raise"],
                unrepaired_declared=harm == "declared by affected: account lost, unrepaired")
    return v.evaluate(actual_operation=op, evaluated_at=state["checked_at"], clock_healthy=True)


def window(g, counts, *, prior=0, bank=0, closed=0, capacity=None):
    p = g["profile"]
    return project_ambient_window(prior_stock=prior, arrivals=counts, anchored_weight=closed,
        effective_capacity=p["repairCapacityPerWindow"] if capacity is None else capacity,
        criticality=p["criticality"], single_lineage_share=p.get("singleLineageArrivalShare", 1),
        prior_banked_excess=bank)


def recovery(p, rows, previous="normal", **kw):
    return project_recovery(previous_tier=previous, windows=rows, criticality=p["criticality"],
        recovery_windows=p["recoveryWindow"], recovery_margin=p["recoveryMargin"], stock_target=p["stockTarget"],
        amendment_rate_limit=.1, nonattendance_rate_limit=.1, **kw)


class TaggedRepairTests(unittest.TestCase):
    @unittest.skipUnless(all(find_spec(n) for n in ("rfc8785", "jsonschema", "cryptography")), "install v3-proofs")
    def test_tagged_cases(self):
        self.assertEqual(sha256(RAW).hexdigest(), "4fe56f6d23d8f305de1582b4992139e6c0d1254222852d8465596ca080e1a6e5")
        self.assertEqual(len(VECTORS), 46)
        for vector in VECTORS:
            with self.subTest(case=vector["id"]):
                case = vector["id"].split("-")[0]
                g, e = vector["given"], vector["expect"]
                if case in ("BR20", "BR37"):
                    self.attendance(g, e)
                elif case in ("BR21", "BR21b"):
                    self.sponsor(case, g, e)
                elif "BR22" <= case < "BR34":
                    self.ambient(case, g, e)
                elif case == "BR38":
                    # Who actually held authority is a source fact. Test that
                    # a director cannot substitute for the retaining sponsor.
                    sponsor, terminator = g["lineage"]["sponsor"], g["lineage"]["terminator"]
                    self.assertEqual([sponsor, terminator], e["partyOwing"])
                    result = project_reentry(facts(breaching_terminator=terminator, acknowledged_by=terminator,
                        required_parties=(sponsor, terminator), record_parties=(g["director"]["person"], terminator),
                        independent_of=(g["director"]["person"], terminator)))
                    self.assertEqual(result.reason, "REPAIR_PARTIES")
                else:
                    self.record(case, g, e)

    def record(self, case, g, e):
        if case in ("BR08", "BR17", "BR41"):
            with self.assertRaises(ValidationError):
                repair_assessment(case, g)
            return
        result = repair_assessment(case, g)
        if case == "BR40":
            self.assertEqual(bool(result.breaches), e["breachEntered"])
            return
        _, projection = result.breaches[0]
        for name in ("recordValid", "recordComplete", "breachClosed"):
            if name in e:
                self.assertEqual(projection.record_valid, e[name])
        # Match the repair prerequisite and its exclusive time bound. The
        # signed native evaluator consumes this same bound in test_v3_readiness.
        ready = e.get("readinessEstablished", e.get("lineageReadinessEstablished"))
        if ready is not None:
            assessment_time = 899 if g.get("readinessEvidence", {}).get("issuedBeforeBreach") else 999
            valid = result.reentry_eligible and assessment_time > result.readiness_after
            self.assertEqual(valid, ready)
        if "ceiling" in e:
            if isinstance(e["ceiling"], dict):
                self.assertLessEqual(result.standing_ceiling, e["ceiling"]["max"])
            else:
                self.assertEqual(result.standing_ceiling, e["ceiling"])
        if "deltaApplied" in e:
            if isinstance(e["deltaApplied"], dict):
                self.assertGreaterEqual(projection.delta, Decimal(str(e["deltaApplied"]["min"])))
            else:
                self.assertEqual(projection.delta, Decimal(str(e["deltaApplied"])))
        if case == "BR11":
            self.assertEqual(result.actor, g["actor"])
            self.assertEqual(result.breaches[0][0], g["breach"]["anchor"])
        elif case == "BR14":
            self.assertLess(result.standing_ceiling, g["nextEvaluation"]["E_trust"])
        elif case == "BR15":
            class Earn:
                def project(self, *, base_ceiling, acts, **kwargs):
                    return base_ceiling + len(acts)
            acts = tuple(EarnedRepairAct(f"sha256:{i:064x}", 949, result.lineage, "sha256:"+"a"*64, b"{}", True, True)
                         for i in range(g["actsOffered"]["recordedBeforeRecord"]))
            self.assertEqual(project_earned_ceiling(projection, acts, lineage=result.lineage, evaluated_at=1000,
                                                   profile_bytes=b"{}", adapter=Earn()), e["ceiling"])
        elif case == "BR16":
            record = json.loads(result.authenticated_state_bytes)["breaches"][0]["record_facts"]
            self.assertEqual(record["residual_harm"], e["residualHarmRecorded"])
            self.assertEqual(bool(record["open_to"]), e["recordOpen"])
        elif case == "BR19":
            later = g["laterAttendance"]
            amended = dict(g["reconciliation"], residual_harm=later["amendResidualHarm"],
                           affectedDeclined=False, open_to=[])
            current = repair_assessment(case, dict(g, reconciliation=amended))
            self.assertTrue(current.reentry_eligible)
            self.assertEqual(current.standing_ceiling, g["ceilingBefore"])
        elif case == "BR34":
            item = g["reconciliation"]
            anchor = RepairCapacityRecord(item["breach_anchor"], item["broughtToAnchorBy"], item["at"], True, True)
            repairer = g["repairer"]
            projected = project_repair_capacity(declared_capacity=g["profile"]["repairCapacityPerWindow"],
                windows=(RepairCapacityWindow(0, 1, True, (anchor,)),), repairer_interval=g["profile"]["repairerInterval"],
                prior_hard_times=((repairer["id"], repairer["lastHardEntryAnchoredAt"]),))
            self.assertEqual(projected.anchored_record_counts[0], e["stockReducedBy"])
            self.assertEqual(bool(projected.eligible_record_counts[0]), e["countsTowardDemonstratedCapacity"])

    def attendance(self, g, e):
        affected = g["breach"].get("affected", {})
        self.assertTrue(g["sought"]["signedAct"])
        owing = nonattendance_breach_lineages(seeking_lineage=g.get("lineage", "lineage:a"),
            seeker_attended=g["sought"].get("attended", True), route_followed=g["sought"].get("routeFollowed", True),
            affected_agent_lineage=affected.get("lineage"),
            affected_terminator_attended=g.get("affectedTerminator", {}).get("attended"))
        self.assertEqual(owing, (e["newBreach"]["onLineage"],))
        if affected:
            other = affected["terminator"]
            parties = ("terminator:a", other)
            projected = project_reentry(facts(required_parties=parties, record_parties=parties, independent_of=parties,
                declined_parties=(other,), open_to=(other,), route_followed=True, residual_harm="undeclared"))
            self.assertEqual(projected.record_valid, e["recordMayProceed"])

    def sponsor(self, case, g, e):
        import rfc8785
        v, state, ctx, raw, body, profile = sponsorship()
        state["root"] = body["terminator"]["reference"] = g["root"]
        state["body_digest"] = _digest(body, "sha256")
        count = g["profile"]["unreconciledSponsorshipCount"]
        profile["aggregate_count_limit"] = count
        for entry in profile["entry_classes"].values():
            entry["count_limit"] = count
        v = replace(v, profile_bytes=rfc8785.dumps(profile))
        ctx["sponsorship_repair_profile_digest"] = state["profile_digest"] = _digest(profile, "sha256")
        state["context_digest"] = _digest(ctx, "sha256")
        def eligible(n):
            state["counts"]["misattestation"] = n
            return v.evaluate(raw, context_bytes=rfc8785.dumps(ctx), evaluated_at=1800000004, clock_healthy=True).eligible
        if case == "BR21":
            self.assertEqual(eligible(g["unreconciledBreachesOnLineages"]), e["bondOpened"])
        else:
            self.assertEqual(eligible(1), e["bondOpenedWhileUnreconciled"])
            self.assertTrue(repair_assessment(case, g).reentry_eligible)
            self.assertEqual(eligible(g["unreconciledBreachesOnLineagesAfterRecord"]), e["bondOpenedAfterRecord"])

    def ambient(self, case, g, e):
        p = g.get("profile")
        if case == "BR24":
            outer, inner = g["zones"]["enclosing"], g["zones"]["enclosed"]
            result = project_ambient_window(prior_stock=0, arrivals=(), anchored_weight=0, effective_capacity=4,
                criticality=2, single_lineage_share=1, enclosing_indices=(outer["B"],))
            self.assertEqual(result.local_index, inner["B"])
            self.assertEqual(result.heard_index, e["heardBy"][inner["id"]]["min"])
        elif case == "BR26":
            self.assertEqual(reference_criticality_valid(p["criticality"], g["measuredReproductionAtIdle"]), e["criticalityValid"])
        elif case == "BR29":
            windows = tuple(RepairCapacityWindow(i, i+1, row["U"] > 0,
                tuple(RepairCapacityRecord(f"sha256:{100*i+j:064x}", f"root:{j}", i, True, True)
                      for j in range(row["R"]))) for i, row in enumerate(g["recoveryWindow"]))
            capacity = project_repair_capacity(declared_capacity=p["repairCapacityPerWindow"], windows=windows)
            self.assertEqual(capacity.effective_capacity, e["effectiveCapacity"])
            row = RecoveryWindow(g["window"]["Z"]/capacity.effective_capacity, 8, 0, 0, 0)
            self.assertEqual(recovery(p, (row,)).tier, e["tier"])
        elif case in ("BR30", "BR31"):
            crisis = (RecoveryWindow(g.get("rhoHeldOverRecoveryWindow", 2), 8, 1, 0, 0),)*p["recoveryWindow"]
            result = recovery(p, crisis, crisis_invariants_preserved=case != "BR31")
            self.assertEqual(result.tier, "crisis")
            self.assertFalse(result.emergency_authorized)
            self.assertEqual(result.consequential_hosting_forbidden, case == "BR31")
        elif case == "BR32":
            peer = g["verifierFromPeer"]
            result = project_reentry(facts(verifier=peer["party"], independent_of=() if not peer["independentOfParties"] else facts().independent_of))
            self.assertEqual(result.record_valid, e["recordValid"])
        elif case == "BR33":
            rows = tuple(RecoveryWindow(w["rho"], w["U"], w["bankedExcess"], w["amendRate"], w["seekNotAttendRate"])
                         for w in g["windows"])
            self.assertEqual(recovery(p, rows[:1], g["tier"]).tier, e["tierAfterWindow1"])
            result = recovery(p, rows, g["tier"])
            self.assertEqual(result.tier, e["tierAfterWindow4"])
            self.assertTrue(result.rule_repair_required)
        else:
            stock, bank = g.get("U", 0), 0
            for i, row in enumerate(g.get("windows", [g.get("window")])):
                # Aggregate Z is already capped. Model distinct contributing lineages.
                arrivals = tuple((a["lineage"], a["count"]) for a in row["arrivals"]) if "arrivals" in row else tuple(
                    (f"lineage:{n}", 1) for n in range(row["Z"]))
                result = window(g, arrivals, prior=stock, bank=bank, closed=row.get("R", 0))
                if case == "BR23":
                    self.assertEqual(result.capacity_known, e["capacityKnown"])
                    self.assertEqual(result.saturated, e["saturated"])
                    self.assertEqual(result.supervision_floor, "assisted")
                    continue
                for name, value in (("rho", result.utilization), ("U", result.open_stock), ("B", result.local_index),
                                    ("Z", result.arrival), ("stockChangeReported", result.stock_change)):
                    if name in e:
                        expected = e[name][i] if isinstance(e[name], list) else e[name]
                        self.assertEqual(value, Fraction(str(expected)))
                if case == "BR27":
                    self.assertGreaterEqual(result.stock_change, e["stockGrowthPerWindow"]["min"])
                if case == "BR27b":
                    self.assertEqual(result.durable_capacity_exceeded, e["arrivalsAboveDemonstratedCapacityReported"])
                if not arrivals and not row["R"]:
                    self.assertEqual(result.banked_excess, bank)
                stock, bank = result.open_stock, result.banked_excess

    def test_missing_harm_and_attendance_boundaries(self):
        self.assertFalse(project_reentry(facts(residual_harm=" \n ")).record_valid)
        args = dict(seeking_lineage="lineage:a", seeker_attended=True, route_followed=True)
        self.assertEqual(nonattendance_breach_lineages(**args), ())
        with self.assertRaises(ValidationError):
            nonattendance_breach_lineages(**args, affected_agent_lineage="lineage:b")
        self.assertEqual(nonattendance_breach_lineages(**dict(args, route_followed=False),
            affected_agent_lineage="lineage:b", affected_terminator_attended=False), ())
        before_route = dict(args, route_followed=False, affected_agent_lineage="lineage:b")
        self.assertEqual(nonattendance_breach_lineages(**before_route), ())
        self.assertEqual(nonattendance_breach_lineages(**dict(before_route, seeker_attended=False)),
                         ("lineage:a",))
        with self.assertRaises(ValidationError):
            nonattendance_breach_lineages(**before_route, affected_terminator_attended=0)
