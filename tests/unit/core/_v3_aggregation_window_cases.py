"""Run tagged aggregation entries through signed native evaluations."""

from decimal import Decimal
import json
from pathlib import Path

from kinetic_trust_library.v3.api import read_aggregation_statistic


_SPEC = Path(__file__).parents[3] / "spec/proposals/aggregation-empty-window-v1.json"


def declare_host_feeds(profile):
    """Let each of the three tagged hosts alone read one signal of evidence_density."""
    factor = profile["risk_factors"]["evidence_density"]
    factor["signals"].append("time.sequence.dependency_depth")
    factor["aggregation"]["parameters"]["weights"] = [0.4, 0.4, 0.2]
    for name in [name for name, feed in profile["feeds"].items() if set(feed["populates"]) & set(factor["signals"])]:
        del profile["feeds"][name]
    for host, signal in zip(("host-001", "host-002", "host-003"), factor["signals"], strict=True):
        profile["feeds"][host] = {"populates": [signal]}


def report_entries(factor, entries):
    """Report the tagged entries as raw readings. A host without one repeats the first value."""
    level = next((value for value in map(read_aggregation_statistic, entries) if value is not None), 0)
    reported = {entry["host"]: entry for entry in entries}
    for signal in factor["signals"].values():
        for host, reading in signal["readings"].items():
            reading["raw"] = reported.get(host, float(level))


def check_aggregation_windows(test, level, environment, operation_bytes, software, evaluate):
    for case in json.loads(_SPEC.read_text())["vectors"]:
        with test.subTest(level=level, case=case["id"]):
            given, expected = case["given"], case["expect"]
            if case["role"] == "consumer":
                entries = given["aggregations"]
            elif "entry" in expected:
                entries = [expected["entry"]]
                for statistic in expected["absent"]:
                    test.assertIsNone(read_aggregation_statistic(entries[0], statistic))
                for statistic in ("value", "min", "max", "p95"):
                    if statistic in entries[0]:
                        test.assertEqual(read_aggregation_statistic(entries[0], statistic),
                                         Decimal(str(entries[0][statistic])))
            else:
                observed, unavailable = given["hosts"]
                readings = given["hosts"][observed]
                entries = [
                    {"host": observed, "sample_count": len(readings), "value": readings[0]["value"]},
                    {"host": unavailable, **expected["entry_for"][unavailable]},
                ]
                test.assertEqual(len(entries), expected["aggregations_length"])

            observed_hosts = [entry["host"] for entry in entries if read_aggregation_statistic(entry) is not None]
            unavailable_hosts = [entry["host"] for entry in entries if entry["host"] not in observed_hosts]
            if case["role"] == "consumer":
                test.assertEqual(observed_hosts, expected["observations_used"])
                test.assertEqual(unavailable_hosts, expected["unavailable"])
            environment.aggregation_entries = entries
            try:
                core, _ = software.assess(operation_bytes, evaluated_at=1000)
                result = evaluate()
            finally:
                environment.aggregation_entries = None
            density = next(factor for factor in core.risk.factors if factor.factor == "evidence_density")
            if unavailable_hosts:
                test.assertIsNone(density.value)
                test.assertEqual(density.decision_stress, Decimal(1))
                test.assertIsNone(core.risk.measured_risk)
                test.assertFalse(core.capacity.capacity_known)
                test.assertTrue(all(
                    any(item.input == host and item.layer == "feed" for item in density.undefined_inputs)
                    for host in unavailable_hosts
                ))
                test.assertEqual(result.reason, "TRUST_INSUFFICIENT")
                test.assertEqual(result.supervision, "silent_veto")
                test.assertIsNone(result.expires_at)
            else:
                test.assertEqual(density.value, Decimal(str(entries[0]["value"])))
                test.assertTrue(core.capacity.capacity_known)
                # The baseline request still exceeds the reduced measured capacity.
                test.assertEqual(core.capacity.relation, "above")
                test.assertEqual(result.reason, "TRUST_INSUFFICIENT")
                test.assertIsNone(result.expires_at)
