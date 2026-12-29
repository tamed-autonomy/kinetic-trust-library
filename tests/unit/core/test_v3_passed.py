"""Bytes that passed a check are remembered, and nothing else."""

import copy
import json
import unittest
from importlib.util import find_spec
from unittest.mock import Mock, patch
from urllib.parse import urlsplit

from kinetic_trust_library._uri import _validate_absolute_uri
from kinetic_trust_library.errors import ProofFormatError, ValidationError
from kinetic_trust_library.v3.canonical_json import canonical_json
from kinetic_trust_library.v3.passed import Calculated, Passed

from ._v3_declaration_fixture import declare_sources, sensor_configurations
from .test_v3_deployment_declaration import fixture


class PassedBytes(unittest.TestCase):
    def test_it_knows_exact_bytes_only(self):
        passed = Passed()
        self.assertNotIn(b"{}", passed)
        passed.add(b"{}")
        self.assertIn(b"{}", passed)
        self.assertNotIn(b"{} ", passed)

    def test_what_can_change_or_lie_is_not_remembered(self):
        class Other(bytes):
            pass

        passed = Passed()
        for value in (bytearray(b"{}"), memoryview(b"{}"), Other(b"{}")):
            with self.subTest(type=type(value)):
                passed.add(value)
                self.assertNotIn(b"{}", passed)
        passed.add(b"{}")
        for value in (bytearray(b"{}"), memoryview(b"{}"), Other(b"{}")):
            with self.subTest(type=type(value)):
                self.assertNotIn(value, passed)

    def test_it_does_not_grow_without_end(self):
        passed = Passed()
        for number in range(5000):
            passed.add(b"%d" % number)
            self.assertIn(b"%d" % number, passed)
            self.assertLessEqual(len(passed._digests), 1024)

    def test_it_keeps_no_content(self):
        """What passes can be private, and large."""
        passed = Passed()
        passed.add(b"private" * 1000)
        self.assertEqual([len(each) for each in passed._digests], [32])


class CalculatedResults(unittest.TestCase):
    def test_the_same_bytes_are_calculated_once(self):
        calculated, work = Calculated(), Mock(side_effect=["one", "two"])
        for _ in range(3):
            self.assertEqual(calculated.of(b"a", work), "one")
        self.assertEqual(calculated.of(b"b", work), "two")
        self.assertEqual(work.call_count, 2)

    def test_an_error_is_not_remembered(self):
        calculated, work = Calculated(), Mock(side_effect=[ValueError, "now"])
        with self.assertRaises(ValueError):
            calculated.of(b"a", work)
        self.assertEqual(calculated.of(b"a", work), "now")

    def test_what_can_change_or_lie_is_calculated_each_time(self):
        class Other(bytes):
            pass

        calculated = Calculated()
        calculated.of(b"{}", lambda: "of the bytes")
        for value in (bytearray(b"{}"), memoryview(b"{}"), Other(b"{}")):
            with self.subTest(type=type(value)):
                self.assertEqual(calculated.of(value, lambda: "its own"), "its own")
        self.assertEqual(calculated.of(b"{}", lambda: "again"), "of the bytes")

    def test_it_does_not_grow_without_end(self):
        calculated = Calculated()
        for number in range(5000):
            self.assertEqual(calculated.of(b"%d" % number, lambda: number), number)
            self.assertLessEqual(len(calculated._results), 1024)

    def test_it_keeps_no_content(self):
        calculated = Calculated()
        calculated.of(b"private" * 1000, lambda: 1)
        self.assertEqual([len(each) for each in calculated._results], [32])


@unittest.skipUnless(
    all(find_spec(name) for name in ("rfc8785", "jsonschema")), "install v3-proofs"
)
class CanonicalBytes(unittest.TestCase):
    def parse(self, raw):
        from kinetic_trust_library.v3.trust_proof_json import _parse_jcs_object

        return _parse_jcs_object(raw)

    def test_they_are_checked_once(self):
        from kinetic_trust_library.v3 import trust_proof_json as strict

        raw = b'{"a":[1,0.5,"checked once"]}'
        self.parse(raw)
        with patch.object(strict, "_check_tree", side_effect=AssertionError):
            self.assertEqual(self.parse(raw), json.loads(raw))

    def test_everybody_gets_an_object_of_their_own(self):
        raw = b'{"a":[1,0.5,"my own"]}'
        for _ in range(4):
            found = self.parse(raw)
            self.assertEqual(found, json.loads(raw))
            found["a"].append("changed")

    def test_others_never_pass(self):
        for _ in range(3):
            for raw in (
                b'{"a":1.0}',
                b'{"b":1,"a":1}',
                b'{"a":1,"a":1}',
                b'{"a":NaN}',
                b"[]",
                b"\xff",
            ):
                with self.subTest(raw=raw), self.assertRaises(ProofFormatError):
                    self.parse(raw)

    def test_bytes_that_lie_change_nothing_for_others(self):
        class Lying(bytes):
            def decode(self, *_):
                return "{}"

            def __ne__(self, _):
                return False

        raw = b'{"a":1,"a":2}'
        self.parse(Lying(raw))
        with self.assertRaises(ProofFormatError):
            self.parse(raw)

    def test_a_missing_package_is_noticed_also_for_known_bytes(self):
        self.parse(b"{}")
        with patch.dict("sys.modules", {"rfc8785": None}):
            with self.assertRaisesRegex(ProofFormatError, "unavailable"):
                self.parse(b"{}")


@unittest.skipUnless(
    all(find_spec(name) for name in ("rfc8785", "jsonschema")), "install v3-proofs"
)
class Declarations(unittest.TestCase):
    def test_a_complete_one_is_checked_once(self):
        from kinetic_trust_library.v3 import deployment_declaration as declaration

        raw = canonical_json(fixture())
        first = declaration.validate_deployment_declaration(raw)
        first["zone_id"] = "changed"
        with patch.object(declaration, "_require_schema", side_effect=AssertionError):
            again = declaration.validate_deployment_declaration(raw)
        self.assertEqual(again, fixture())

    def test_a_wrong_one_is_refused_each_time(self):
        """Whichever check finds it, from the first to the last."""
        from kinetic_trust_library.v3.deployment_declaration import (
            validate_deployment_declaration,
        )

        def unknown(profile):
            profile["unknown"] = 1

        def weights(profile):
            next(iter(profile["risk_factors"].values()))["weight"] /= 2

        def supplier(profile):
            profile["demand_inputs"]["moment_criticality"]["supplier"] = "requester"

        def thresholds(profile):
            profile["envelope_thresholds"] = {"m_veto": 0.3, "m_allow": 0.2}

        def quorum(profile):
            digest = "sha256:" + "a" * 64
            profile["oracle_consensus"] = {
                "protocol_id": "protocol",
                "protocol_version": "1",
                "protocol_spec_digest": digest,
                "membership_epoch": 1,
                "members": [
                    {"node_id": f"node-{n}", "key_id": f"key-{n}", "control_domain": f"domain-{n}"}
                    for n in range(4)
                ],
                "fault_tolerance": 1,
                "quorum": 2,
            }

        def routes(profile):
            profile["boundary"]["affected_outside"] = [
                {"class": "neighbours", "review_route": route} for route in ("a", "b")
            ]

        reasons = set()
        for change in (unknown, weights, supplier, thresholds, quorum, routes):
            profile = copy.deepcopy(fixture())
            change(profile)
            raw = canonical_json(profile)
            said = set()
            for _ in range(3):
                with self.subTest(change=change.__name__):
                    with self.assertRaises(ValidationError) as caught:
                        validate_deployment_declaration(raw)
                    said.add(str(caught.exception))
            with self.subTest(change=change.__name__):
                self.assertEqual(len(said), 1)
            reasons |= said
        self.assertEqual(len(reasons), 6)


URI = "https://example.org/a"


@unittest.skipUnless(
    all(find_spec(name) for name in ("rfc8785", "jsonschema")), "install v3-proofs"
)
class Operations(unittest.TestCase):
    def operation(self, **changes):
        names = ("subject", "actor", "audience", "operation", "resource", "replay_domain")
        return {**dict.fromkeys(names, URI), "request_id": "r", "parameters": {"a": [1]}, **changes}

    def read(self, operation):
        from kinetic_trust_library.v3.demand_operation import canonical_demand_operation_bytes

        return canonical_demand_operation_bytes(operation)

    def test_one_is_checked_once(self):
        from kinetic_trust_library.v3 import demand_operation

        raw = self.read(self.operation())
        with patch.object(demand_operation, "_operation_validator", side_effect=AssertionError):
            self.assertEqual(self.read(self.operation()), raw)
        self.assertEqual(json.loads(raw), self.operation())

    def test_a_wrong_one_is_refused_each_time(self):
        for _ in range(3):
            with self.assertRaisesRegex(ValidationError, "fails proposed schema"):
                self.read(self.operation(subject="no uri"))

    def test_the_type_of_a_text_does_not_matter(self):
        class Text(str):
            pass

        for text in ("no uri", Text("no uri")):
            with self.subTest(type=type(text)), self.assertRaises(ValidationError):
                self.read(self.operation(resource=text))
        self.assertEqual(self.read(self.operation(resource=Text(URI))), self.read(self.operation()))

    def test_what_is_returned_is_what_was_checked(self):
        """Somebody changes the operation while it is checked."""
        from kinetic_trust_library.v3 import demand_operation

        real = demand_operation._operation_validator()
        shared = self.operation(subject="no uri either")

        class Meanwhile:
            def is_valid(self, value):
                shared["subject"] = URI
                return real.is_valid(value)

        with patch.object(demand_operation, "_operation_validator", Meanwhile):
            with self.assertRaises(ValidationError):
                self.read(shared)
        with self.assertRaises(ValidationError):
            self.read(self.operation(subject="no uri either"))

        shared = self.operation(request_id="changes")

        class Later:
            def is_valid(self, value):
                try:
                    return real.is_valid(value)
                finally:
                    shared["subject"] = "no uri"

        with patch.object(demand_operation, "_operation_validator", Later):
            raw = self.read(shared)
        self.assertEqual(json.loads(raw), self.operation(request_id="changes"))

    def test_two_members_with_one_name(self):
        """Python can hold that, and its JSON reader keeps only the last one."""

        class Name(str):
            def __hash__(self):
                return 1

            def __eq__(self, other):
                return self is other

        operation = {Name("subject"): "no uri", **self.operation()}
        self.assertEqual(len(operation), len(self.operation()) + 1)
        for _ in range(2):
            with self.assertRaisesRegex(ValidationError, "cannot be canonicalized"):
                self.read(operation)

    def test_what_canonical_json_has_no_room_for(self):
        deep = []
        for _ in range(40):
            deep = [deep]
        for value in (deep, 2**53, 1e300, float("nan"), "\ud800", b"bytes"):
            with self.subTest(value=str(value)[:9].encode("ascii", "replace")):
                with self.assertRaisesRegex(ValidationError, "cannot be canonicalized"):
                    self.read(self.operation(parameters={"a": value}))


@unittest.skipUnless(
    all(find_spec(name) for name in ("rfc8785", "jsonschema", "cryptography")),
    "install v3-proofs",
)
class ReadinessRecords(unittest.TestCase):
    def profile(self, **changes):
        operation = {
            "operation_id": "urn:ktp:operation:write",
            "scope": {
                "zone_id": "zone:alpha",
                "resource_id": "urn:resource:test",
                "environment_digest": "sha256:" + "a" * 64,
                "parameters_digest": "sha256:" + "a" * 64,
            },
            "assessment_spec_digest": "sha256:" + "a" * 64,
            "max_age_seconds": 300,
            "required_checks": ["rollback"],
            "assessor_ids": ["assessor-1"],
        }
        return {
            "profile_version": "ktp-readiness-profile-v1",
            "profile_id": "readiness",
            "version": 1,
            "conformance_level": 2,
            "assessor_registry_digest": "sha256:" + "b" * 64,
            "operations": [operation],
            **changes,
        }

    def check(self, profile, level=2):
        from kinetic_trust_library.v3._readiness_reference import validate

        validate("profile", profile, level)

    def test_one_is_held_to_its_schema_once(self):
        from kinetic_trust_library.v3 import _readiness_reference as readiness

        self.check(self.profile())
        with patch.dict(readiness.VALIDATORS, profile=None):
            self.check(self.profile())
            # Everything else is checked each time.
            with self.assertRaisesRegex(readiness.InvalidRecord, "weaker trusted level"):
                self.check(self.profile(), 1)
            with self.assertRaisesRegex(readiness.InvalidRecord, "cryptographic level"):
                self.check(self.profile(), 3)

    def test_a_kind_does_not_stand_for_another(self):
        from kinetic_trust_library.v3 import _readiness_reference as readiness

        self.check(self.profile())
        with self.assertRaisesRegex(readiness.InvalidRecord, "decision schema"):
            readiness.validate("decision", self.profile(), 2)

    def test_a_wrong_one_is_refused_each_time(self):
        from kinetic_trust_library.v3 import _readiness_reference as readiness

        for _ in range(3):
            with self.assertRaisesRegex(readiness.InvalidRecord, "'unknown' was unexpected"):
                self.check(self.profile(unknown=1))

    def test_one_that_changes_meanwhile_does_not_count_for_others(self):
        from kinetic_trust_library.v3 import _readiness_reference as readiness

        real = readiness.VALIDATORS["profile"]
        shared = self.profile(unknown=2)

        class Meanwhile:
            is_valid = real.is_valid

            def iter_errors(self, value):
                shared.pop("unknown", None)
                return real.iter_errors(value)

        with patch.dict(readiness.VALIDATORS, profile=Meanwhile()):
            self.check(shared)
        with self.assertRaises(readiness.InvalidRecord):
            self.check(self.profile(unknown=2))


@unittest.skipUnless(
    all(find_spec(name) for name in ("rfc8785", "jsonschema")), "install v3-proofs"
)
class InstalledSchemas(unittest.TestCase):
    def bundle(self, rule):
        from kinetic_trust_library.v3.complete_proof_verifier import InstalledSchemaBundle

        name = "https://example.org/schema"
        dialect = "https://json-schema.org/draft/2020-12/schema"
        schema = {"$id": name, "$schema": dialect, "properties": {"a": rule}}
        return InstalledSchemaBundle((canonical_json(schema),), name)

    def test_a_payload_is_checked_once_for_each_bundle(self):
        from kinetic_trust_library.v3 import complete_proof_verifier as verifier

        number, text = self.bundle({"type": "number"}), self.bundle({"type": "string"})
        for _ in range(3):
            self.assertTrue(number.valid(b'{"a":1}'))
            self.assertFalse(text.valid(b'{"a":1}'))
        _, passed = verifier._installed_validator(number.schemas, number.root_id)
        self.assertIn(b'{"a":1}', passed)
        with patch.object(verifier, "_installed_validator", return_value=(None, passed)):
            self.assertTrue(number.valid(b'{"a":1}'))
            self.assertFalse(number.valid(b'{"a":2}'))

    def test_the_same_schemas_with_another_root(self):
        from kinetic_trust_library.v3.complete_proof_verifier import InstalledSchemaBundle

        names = "https://example.org/number", "https://example.org/text"
        dialect = "https://json-schema.org/draft/2020-12/schema"
        schemas = tuple(
            canonical_json({"$id": name, "$schema": dialect, "properties": {"a": {"type": kind}}})
            for name, kind in zip(names, ("number", "string"))
        )
        number, text = (InstalledSchemaBundle(schemas, name) for name in names)
        for _ in range(2):
            self.assertTrue(number.valid(b'{"a":1}'))
            self.assertFalse(text.valid(b'{"a":1}'))

    def test_a_full_stack_is_no_answer(self):
        """With ``not``, the wrong answer to a format would let a payload pass."""
        import kinetic_trust_library.v3.schema_formats as formats

        bundle = self.bundle({"not": {"format": "uri"}})
        for error in (RecursionError, MemoryError):
            for place in ("split", "port", "hostname"):
                raw = canonical_json({"a": f"https://example.org/{error.__name__}/{place}"})

                class Parsed:
                    def __init__(self, text):
                        self._parsed = urlsplit(text)

                    def __getattr__(self, name):
                        if name == place:
                            raise error
                        return getattr(self._parsed, name)

                def parser(text):
                    if place == "split":
                        raise error
                    return Parsed(text)

                def full(value, *, name):
                    return _validate_absolute_uri(value, name=name, parser=parser)

                with self.subTest(error=error, place=place):
                    with patch.object(formats, "validate_absolute_uri", full):
                        self.assertFalse(bundle.valid(raw))
                        with self.assertRaises(error):
                            full(json.loads(raw)["a"], name="this")
                    self.assertFalse(bundle.valid(raw))
        self.assertTrue(bundle.valid(b'{"a":"no uri"}'))


@unittest.skipUnless(
    all(find_spec(name) for name in ("rfc8785", "jsonschema")), "install v3-proofs"
)
class Installations(unittest.TestCase):
    def setUp(self):
        self.profile = declare_sources(copy.deepcopy(fixture()))

    def test_a_sensor_configuration_is_held_to_its_schema_once(self):
        from kinetic_trust_library.v3 import sensor_config

        given = sensor_configurations(self.profile)
        found = sensor_config.installed_signal_slots(given, self.profile)
        with patch.object(
            sensor_config, "validate_sensor_factor_config", side_effect=AssertionError
        ):
            self.assertEqual(sensor_config.installed_signal_slots(given, self.profile), found)

        def unknown(configurations):
            next(iter(configurations.values()))["unknown"] = 1

        wrong = sensor_configurations(self.profile, unknown)
        for _ in range(3):
            with self.assertRaisesRegex(ValidationError, "invalid v3 sensor configuration"):
                sensor_config.installed_signal_slots(wrong, self.profile)

    def test_the_environment_in_a_declaration_is_checked_once(self):
        from kinetic_trust_library.v3 import deployment_declaration as declaration

        raw = canonical_json(self.profile)
        declaration.environment_declaration(raw)["zone_id"] = "changed"
        with patch.object(declaration, "_require_schema", side_effect=AssertionError):
            self.assertEqual(declaration.environment_declaration(raw), self.profile)
        # This says nothing about the rest of the declaration.
        del self.profile["boundary"]
        sparse = canonical_json(self.profile)
        for _ in range(3):
            declaration.environment_declaration(sparse)
            with self.assertRaisesRegex(ValidationError, "complete native deployment"):
                declaration.validate_deployment_declaration(sparse)
        next(iter(self.profile["risk_factors"].values()))["weight"] /= 2
        for _ in range(3):
            with self.assertRaisesRegex(ValidationError, "sum exactly to one"):
                declaration.environment_declaration(canonical_json(self.profile))


if __name__ == "__main__":
    unittest.main()
