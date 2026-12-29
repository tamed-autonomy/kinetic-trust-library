"""What has passed a check is remembered, and nothing else."""

import copy
import json
import unittest
from importlib.util import find_spec
from unittest.mock import patch

from kinetic_trust_library.errors import ProofFormatError, ValidationError
from kinetic_trust_library.v3.canonical_json import canonical_json
from kinetic_trust_library.v3.passed import Passed, RememberingValidator

from .test_v3_deployment_declaration import fixture


class Counting:
    """A validator that takes only lists of numbers, and counts how often it is asked."""

    schema = {"type": "array"}

    def __init__(self):
        self.asked = 0

    def iter_errors(self, value):
        self.asked += 1
        if type(value) is not list:
            yield "no list"
            return
        for each in value:
            if type(each) not in (int, float):
                yield each


class PassedValues(unittest.TestCase):
    def test_it_knows_exact_bytes_only(self):
        passed = Passed()
        self.assertNotIn(b"{}", passed)
        passed.add(b"{}")
        self.assertIn(b"{}", passed)
        self.assertNotIn(b"{} ", passed)

    def test_it_does_not_grow_without_end(self):
        passed = Passed(3)
        for number in range(100):
            passed.add(b"%d" % number)
            self.assertIn(b"%d" % number, passed)
            self.assertLessEqual(sum(b"%d" % each in passed for each in range(100)), 3)

    def test_it_keeps_no_content(self):
        """What passes can be private, and large."""
        passed = Passed()
        passed.add(b"private" * 1000)
        self.assertEqual([len(each) for each in passed._digests], [32])


class Remembering(unittest.TestCase):
    def setUp(self):
        self.inner = Counting()
        self.validator = RememberingValidator(self.inner)

    def test_what_passed_is_not_checked_again(self):
        for _ in range(3):
            self.assertTrue(self.validator.is_valid([1, 2]))
            self.assertEqual(list(self.validator.iter_errors([1, 2])), [])
        self.assertEqual(self.inner.asked, 1)
        self.assertTrue(self.validator.is_valid([2, 1]))
        self.assertEqual(self.inner.asked, 2)

    def test_what_did_not_pass_is_checked_again(self):
        for asked in (1, 2):
            self.assertFalse(self.validator.is_valid(["a", "b"]))
            self.assertEqual(self.inner.asked, asked)
        # Also after somebody has read all the errors.
        for _ in range(2):
            self.assertEqual(list(self.validator.iter_errors(["a", "b"])), ["a", "b"])

    def test_a_check_that_was_not_finished_says_nothing(self):
        errors = self.validator.iter_errors([1, "a"])
        self.assertEqual(next(errors), "a")
        errors.close()
        self.assertFalse(self.validator.is_valid([1, "a"]))

    def test_other_values_with_the_same_canonical_form(self):
        """The rfc8785 package writes a tuple as a list, and 1.0 as 1."""
        self.assertTrue(self.validator.is_valid([1, 2]))
        self.assertFalse(self.validator.is_valid((1, 2)))
        self.assertTrue(self.validator.is_valid([1.0, 2]))
        self.assertEqual(self.inner.asked, 3)

    def test_a_value_without_a_canonical_form(self):
        for value in (float("nan"), 2**53, "\ud800"):
            with self.subTest(value=value):
                self.inner.asked = 0
                expected = type(value) is not str
                for asked in (1, 2):
                    self.assertEqual(self.validator.is_valid([value]), expected)
                    self.assertEqual(self.inner.asked, asked)

    def test_each_validator_has_its_own_memory(self):
        self.assertTrue(self.validator.is_valid([1]))
        other = RememberingValidator(Counting())
        other.is_valid([1])
        self.assertEqual(other._validator.asked, 1)
        self.assertEqual(self.validator.schema, {"type": "array"})


@unittest.skipUnless(
    all(find_spec(name) for name in ("rfc8785", "jsonschema")), "install v3-proofs"
)
class Used(unittest.TestCase):
    def test_canonical_bytes_are_parsed_again_but_not_checked_again(self):
        from kinetic_trust_library.v3 import trust_proof_json as strict

        raw = b'{"a":[1,0.5,"checked once"]}'
        first = strict._parse_jcs_object(raw)
        first["a"].append("changed")
        with patch.object(strict, "_check_tree", side_effect=AssertionError):
            again = strict._parse_jcs_object(raw)
        self.assertEqual(again, json.loads(raw))

    def test_bytes_that_are_not_canonical_never_pass(self):
        from kinetic_trust_library.v3.trust_proof_json import _parse_jcs_object

        for _ in range(2):
            for raw in (b'{"a":1.0}', b'{"b":1,"a":1}', b'{"a":1,"a":1}', b"[]", b'{"a":NaN}'):
                with self.subTest(raw=raw), self.assertRaises(ProofFormatError):
                    _parse_jcs_object(raw)

    def test_a_missing_package_is_noticed_also_for_known_bytes(self):
        from kinetic_trust_library.v3.trust_proof_json import _parse_jcs_object

        _parse_jcs_object(b"{}")
        with patch.dict("sys.modules", {"rfc8785": None}):
            with self.assertRaisesRegex(ProofFormatError, "unavailable"):
                _parse_jcs_object(b"{}")

    def test_a_declaration_is_checked_once(self):
        from kinetic_trust_library.v3 import deployment_declaration as declaration

        profile = fixture()
        raw = canonical_json(profile)
        first = declaration.validate_deployment_declaration(raw)
        first["zone_id"] = "changed"
        with patch.object(declaration, "_require_schema", side_effect=AssertionError):
            again = declaration.validate_deployment_declaration(raw)
        self.assertEqual(again, profile)
        for _ in range(2):
            wrong = {**profile, "version": 0}
            with self.assertRaises(ValidationError):
                declaration.validate_deployment_declaration(canonical_json(wrong))
            # The schema takes this one, and a later check does not.
            wrong = copy.deepcopy(profile)
            next(iter(wrong["risk_factors"].values()))["weight"] /= 2
            with self.assertRaisesRegex(ValidationError, "sum exactly to one"):
                declaration.validate_deployment_declaration(canonical_json(wrong))

    def test_the_schemas_that_every_decision_needs(self):
        from kinetic_trust_library.v3 import _readiness_reference as readiness
        from kinetic_trust_library.v3 import boundary, demand_operation, sensor_config
        from kinetic_trust_library.v3 import deployment_declaration as declaration
        from kinetic_trust_library.v3.api import native_schema_bundle
        from kinetic_trust_library.v3.complete_proof_verifier import _installed_validator

        bundle = native_schema_bundle()
        for validator in (
            *readiness.VALIDATORS.values(),
            boundary._validator(),
            demand_operation._operation_validator(),
            sensor_config._validator(),
            declaration._resources()[0],
            declaration._section_validator("risk_factors"),
            _installed_validator(bundle.schemas, bundle.root_id),
        ):
            with self.subTest(schema=validator.schema.get("$id")):
                self.assertIsInstance(validator, RememberingValidator)
                self.assertFalse(validator.is_valid({"unknown": 1}))


if __name__ == "__main__":
    unittest.main()
