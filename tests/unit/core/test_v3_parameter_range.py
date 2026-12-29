"""docs/parameter-ranges.md: one readiness test for a declared range of parameters."""

import hashlib
import json
import re
import sys
import unittest
from base64 import urlsafe_b64encode
from importlib.util import find_spec
from pathlib import Path
from unittest.mock import patch

from kinetic_trust_library.errors import ValidationError

GUIDE = Path(__file__).parents[3] / "docs" / "parameter-ranges.md"
LARGEST = 2**53 - 1
TEXT = {"kind": "text", "min_length": 1, "max_length": 5, "characters": ["a-z", " ", "-"]}
NUMBER = {"kind": "integer", "minimum": -3, "maximum": 500}


def declared(**parameters):
    return {"version": "parameter-range-v1", "parameters": parameters}


@unittest.skipUnless(find_spec("rfc8785"), "install v3-proofs")
class RangeCase(unittest.TestCase):
    def installed(self, declaration):
        import rfc8785
        from kinetic_trust_library.v3.parameter_range import InstalledParameterRange

        return InstalledParameterRange(rfc8785.dumps(declaration))

    def assertCovers(self, declaration, *found):
        for parameters in found:
            with self.subTest(inside=parameters):
                self.assertIs(self.installed(declaration).covers(parameters), True)

    def assertNotCovers(self, declaration, *found):
        for parameters in found:
            with self.subTest(outside=parameters):
                self.assertIs(self.installed(declaration).covers(parameters), False)

    def assertRefused(self, *declarations):
        for declaration in declarations:
            with self.subTest(declaration=declaration), self.assertRaises(ValidationError):
                self.installed(declaration)


class Covering(RangeCase):
    def test_exactly_the_declared_names(self):
        both = declared(a=NUMBER, b=NUMBER)
        self.assertCovers(both, {"a": 1, "b": 2}, {"b": 2, "a": 1})
        self.assertNotCovers(
            both, {}, {"a": 1}, {"a": 1, "b": 2, "c": 3}, {"a": 1, "B": 2}, {"a": 1, "b": None}
        )

    def test_only_an_object(self):
        self.assertNotCovers(declared(a=NUMBER), None, [], [["a", 1]], "a", 1, True, object())
        self.assertNotCovers(declared(a=NUMBER), {1: 1}, {"a": object()}, {"a": {1, 2}})

    def test_every_value_counts(self):
        both = declared(a=NUMBER, b=NUMBER)
        self.assertNotCovers(both, {"a": 1, "b": 501}, {"a": 501, "b": 1})

    def test_a_fixed_value(self):
        self.assertCovers(declared(a={"kind": "fixed", "value": "x"}), {"a": "x"})
        self.assertNotCovers(
            declared(a={"kind": "fixed", "value": "x"}), {"a": "X"}, {"a": "x "}, {"a": ["x"]}
        )
        nested = {"kind": "fixed", "value": {"b": [1, None], "a": True}}
        self.assertCovers(declared(a=nested), {"a": {"a": True, "b": [1, None]}})
        self.assertNotCovers(
            declared(a=nested),
            {"a": {"a": True, "b": [None, 1]}},
            {"a": {"a": 1, "b": [1, None]}},
            {"a": {"a": True, "b": [1, None], "c": 1}},
        )

    def test_nothing_is_like_something_else(self):
        """In Python, 1 == True and 0 == False."""
        for value, others in (
            (1, (True, "1", 1.5, None)),
            (True, (1, "true")),
            (0, (False, None, "")),
            (None, (False, 0, "null")),
        ):
            for name in ("fixed", "choice"):
                more = {"value": value} if name == "fixed" else {"values": [value]}
                with self.subTest(kind=name, value=value):
                    one = declared(a={"kind": name, **more})
                    self.assertCovers(one, {"a": value})
                    self.assertNotCovers(one, *({"a": other} for other in others))

    def test_one_of_a_list(self):
        listed = declared(a={"kind": "choice", "values": ["info", 7, {"b": 1}]})
        self.assertCovers(listed, {"a": "info"}, {"a": 7}, {"a": {"b": 1}})
        self.assertNotCovers(listed, {"a": "inf"}, {"a": 8}, {"a": ["info"]}, {"a": {"b": 2}})

    def test_a_number_at_and_beyond_its_ends(self):
        self.assertCovers(declared(a=NUMBER), {"a": -3}, {"a": 0}, {"a": 500})
        self.assertNotCovers(declared(a=NUMBER), {"a": -4}, {"a": 501}, {"a": 10**30})
        one = declared(a={"kind": "integer", "minimum": 5, "maximum": 5})
        self.assertCovers(one, {"a": 5})
        self.assertNotCovers(one, {"a": 4}, {"a": 6})
        widest = declared(a={"kind": "integer", "minimum": -LARGEST, "maximum": LARGEST})
        self.assertCovers(widest, {"a": LARGEST}, {"a": -LARGEST})
        self.assertNotCovers(widest, {"a": LARGEST + 1}, {"a": -LARGEST - 1})

    def test_a_number_in_another_spelling(self):
        for text in ("5", "5.0", "5e0", "0.5e1", "50E-1"):
            with self.subTest(text=text):
                self.assertCovers(declared(a=NUMBER), json.loads(f'{{"a":{text}}}'))
        self.assertNotCovers(
            declared(a=NUMBER), {"a": 5.5}, {"a": "5"}, {"a": True}, {"a": False}, {"a": [5]}
        )
        for text in ("NaN", "Infinity", "-Infinity", "1e400"):
            with self.subTest(text=text):
                self.assertNotCovers(declared(a=NUMBER), json.loads(f'{{"a":{text}}}'))

    def test_a_text_at_and_beyond_its_lengths(self):
        self.assertCovers(declared(a=TEXT), {"a": "a"}, {"a": "abcde"}, {"a": "a - z"})
        self.assertNotCovers(
            declared(a=TEXT), {"a": ""}, {"a": "abcdef"}, {"a": None}, {"a": ["a"]}
        )
        empty = declared(a={**TEXT, "min_length": 0, "max_length": 0})
        self.assertCovers(empty, {"a": ""})
        self.assertNotCovers(empty, {"a": "a"})

    def test_a_length_counts_code_points(self):
        """Not bytes, and not the halves of UTF-16."""
        wide = declared(a={**TEXT, "characters": ["\U00020000", "é"], "max_length": 2})
        self.assertCovers(wide, {"a": "\U00020000é"})
        self.assertNotCovers(wide, {"a": "ééé"})

    def test_only_declared_characters(self):
        self.assertNotCovers(
            declared(a=TEXT),
            {"a": "A"},
            {"a": "`"},
            {"a": "{"},
            {"a": "a1"},
            {"a": "a\n"},
            {"a": "\na"},
            {"a": "a\x00"},
        )

    def test_letters_that_look_alike(self):
        self.assertNotCovers(
            declared(a=TEXT),
            {"a": "\u0430"},  # Cyrillic a
            {"a": "\uff41"},  # wide a
            {"a": "a\u00a0b"},  # a space that does not break
            {"a": "a\u2010b"},  # another hyphen
            {"a": "a\u200bb"},  # nothing to see
            {"a": "a\u202eb"},  # turns the text around
            {"a": "e\u0301"},  # e and an accent
            {"a": "\ud800"},  # half a character
        )
        one = declared(a={**TEXT, "characters": ["é"]})
        self.assertCovers(one, {"a": "\u00e9"})
        self.assertNotCovers(one, {"a": "e\u0301"})

    def test_the_hyphen(self):
        only = declared(a={**TEXT, "characters": ["-"]})
        self.assertCovers(only, {"a": "-"})
        self.assertNotCovers(only, {"a": ","}, {"a": "."})
        around = declared(a={**TEXT, "characters": [",--"]})
        self.assertCovers(around, {"a": ",-"})
        self.assertNotCovers(around, {"a": "."}, {"a": "+"})


class Declaring(RangeCase):
    def test_the_example_of_the_guide(self):
        found = json.loads(re.search(r"```json\n(.*?)```", GUIDE.read_text("utf-8"), re.S)[1])
        inside = {"format": "plain", "level": "info", "page": 1, "text": "All is well.\n"}
        self.assertCovers(found, inside)
        self.assertNotCovers(found, {**inside, "page": 501}, {**inside, "text": "What?"})

    def test_another_form_of_the_whole(self):
        good = declared(a=NUMBER)
        self.installed(good)
        self.assertRefused(
            {},
            [],
            "parameter-range-v1",
            {**good, "version": "parameter-range-v2"},
            {**good, "version": 1},
            {**good, "more": 1},
            {"version": good["version"]},
            {"parameters": good["parameters"]},
            {**good, "parameters": []},
            {**good, "parameters": ["a"]},
            {**good, "parameters": {}},
        )

    def test_names(self):
        self.installed(declared(**{"n" * 128: NUMBER}))
        self.assertRefused(declared(**{"": NUMBER}), declared(**{"n" * 129: NUMBER}))
        self.installed(declared(**{f"n{i}": NUMBER for i in range(64)}))
        self.assertRefused(declared(**{f"n{i}": NUMBER for i in range(65)}))

    def test_a_name_is_compared_character_by_character(self):
        one = declared(**{"gr\u00f6\u00dfe": NUMBER})
        self.assertCovers(one, {"gr\u00f6\u00dfe": 1})
        self.assertNotCovers(
            one, {"gro\u0308\u00dfe": 1}, {"gr\u00f6sse": 1}, {"Gr\u00f6\u00dfe": 1}
        )

    def test_nothing_in_it_is_invisible(self):
        """Who signs has to see every name and every value."""
        for hidden in ("amount\u200b", "in\u202efo", "a\x00", "e\u0301", "\u3164", "a\tb"):
            with self.subTest(hidden=ascii(hidden)):
                self.assertRefused(
                    declared(amount=NUMBER, **{hidden: NUMBER}),
                    declared(a={"kind": "fixed", "value": hidden}),
                    declared(a={"kind": "fixed", "value": [{"b": ["c", hidden]}]}),
                    declared(a={"kind": "fixed", "value": {"b": {hidden: 1}}}),
                    declared(a={"kind": "choice", "values": ["info", hidden]}),
                )
        for seen in ("a b\nc", "Мир", "\u4e16\u754c", ""):
            with self.subTest(seen=seen):
                self.assertCovers(declared(a={"kind": "fixed", "value": seen}), {"a": seen})

    def test_values_that_no_request_can_hold(self):
        """These are the limits of every signed object in this package."""
        import rfc8785
        from kinetic_trust_library.v3.parameter_range import InstalledParameterRange

        deep = 1
        for _ in range(29):
            deep = [deep]
        self.installed(declared(a={"kind": "fixed", "value": deep}))
        self.assertRefused(declared(a={"kind": "fixed", "value": [deep]}))
        raw = rfc8785.dumps(declared(a={"kind": "fixed", "value": 5}))
        for number in (b"9007199254740992", b"1e+300"):
            with self.subTest(number=number), self.assertRaises(ValidationError):
                InstalledParameterRange(raw.replace(b"5", number))

    def test_unknown_kinds_and_members(self):
        fixed, choice = {"kind": "fixed", "value": 1}, {"kind": "choice", "values": [1]}
        for good in (fixed, choice, NUMBER, TEXT):
            self.installed(declared(a=good))
            self.assertRefused(declared(a={**good, "more": 1}))
            for name in good:
                self.assertRefused(declared(a={n: v for n, v in good.items() if n != name}))
        self.assertRefused(
            declared(a=None),
            declared(a=5),
            declared(a=[NUMBER]),
            declared(a={**NUMBER, "kind": "number"}),
            declared(a={**NUMBER, "kind": ["integer"]}),
            declared(a={"kind": "pattern", "pattern": ".*"}),
            declared(a={"kind": "object", "parameters": {"b": NUMBER}}),
        )

    def test_numbers_that_are_no_limit(self):
        self.assertRefused(
            *(
                declared(a={**NUMBER, name: value})
                for name in ("minimum", "maximum")
                for value in ("1", None, True, 1.5, [1])
            ),
            declared(a={**NUMBER, "minimum": 501}),
            declared(a={**NUMBER, "minimum": 1, "maximum": 0}),
        )

    def test_choices(self):
        def of(*values):
            return declared(a={"kind": "choice", "values": list(values)})

        self.installed(of(1, True, "1", None))
        self.installed(of(*range(256)))
        self.assertRefused(
            of(), of(*range(257)), of(1, 2, 1), of({"a": 1, "b": 2}, {"b": 2, "a": 1})
        )
        self.assertRefused(declared(a={"kind": "choice", "values": "abc"}))
        self.assertRefused(declared(a={"kind": "choice", "values": {"a": 1}}))

    def test_lengths(self):
        self.installed(declared(a={**TEXT, "max_length": 65_536}))
        self.assertRefused(
            declared(a={**TEXT, "max_length": 65_537}),
            declared(a={**TEXT, "min_length": -1}),
            declared(a={**TEXT, "min_length": 6}),
            declared(a={**TEXT, "min_length": True}),
            declared(a={**TEXT, "max_length": "5"}),
            declared(a={**TEXT, "max_length": 5.5}),
        )

    def test_entries_for_characters(self):
        self.installed(declared(a={**TEXT, "characters": [chr(i) for i in range(0x4E00, 0x4F00)]}))
        for wrong in (
            "abc",
            [],
            [""],
            ["ab"],
            ["a_z"],
            ["a-"],
            ["a-zA-Z"],
            ["z-a"],
            ["a-a"],
            [5],
            [None],
            [chr(i) for i in range(0x4E00, 0x4F01)],
        ):
            self.assertRefused(declared(a={**TEXT, "characters": wrong}))
        twice = declared(a={**TEXT, "characters": ["a-z", "b", "b"]})
        self.assertCovers(twice, {"a": "b"})

    def test_characters_that_nobody_can_declare(self):
        """Alone or inside of a range, for a person would not see them."""
        for character in (
            "\x00\t\r\x1b\x7f\x85"  # control
            "\u00a0\u2003\u3000\u2028\u2029"  # spaces and line ends
            "\u200b\u200d\u202e\u2066\ufeff"  # format
            "\u0301\ufe0f\u034f"  # marks
            "\ue000\uffff\u0378"  # private, and without a meaning
            "\u00ad\u115f\u1160\u1885\u1886\u2800\u3164\uffa0\ufffc\U0001d159"  # by name
            "\U0001f600"  # came after Unicode 3.2
        ):
            with self.subTest(code=f"U+{ord(character):04X}"):
                self.assertRefused(declared(a={**TEXT, "characters": [character]}))
        self.installed(declared(a={**TEXT, "characters": ["\u00ac", "\u00ae"]}))
        for entry in ("\u00ac-\u00ae", "a-\u0400", "\u001f- ", " -\u007f"):
            with self.subTest(entry=entry):
                self.assertRefused(declared(a={**TEXT, "characters": [entry]}))

    def test_other_scripts(self):
        for entry, text in (
            ("\u0410-\u044f", "Мир"),
            ("\u4e00-\u9fa5", "\u4e16\u754c"),
            ("\u05d0-\u05ea", "\u05d0"),
            ("\u20ac", "\u20ac"),
            ("\n", "\n"),
            (" -~", "a~ "),
        ):
            with self.subTest(entry=entry):
                self.assertCovers(declared(a={**TEXT, "characters": [entry]}), {"a": text})

    def test_every_python_gives_the_same_answer(self):
        """The digest of all characters that can be declared."""
        from kinetic_trust_library.v3.parameter_range import _is_plain

        found = hashlib.sha256()
        for code in range(sys.maxunicode + 1):
            if _is_plain(code):
                found.update(code.to_bytes(4, "big"))
        self.assertEqual(
            found.hexdigest(), "320bdb9cf9144597e48b2f043bbf432273be6eb5a8c8cd9566439e7d58c37ddb"
        )

    def test_only_canonical_bytes(self):
        import rfc8785
        from kinetic_trust_library.v3.parameter_range import InstalledParameterRange

        good = rfc8785.dumps(declared(a=NUMBER))
        for wrong in (
            good.decode(),
            bytearray(good),
            good + b"\n",
            good.replace(b":500", b":5e2"),
            good.replace(b'"minimum":-3', b'"minimum":-3,"minimum":-3'),
            b"\xff",
            b"",
        ):
            with self.subTest(wrong=wrong), self.assertRaises(ValidationError):
                InstalledParameterRange(wrong)

    def test_how_large_it_can_be(self):
        def of(size):
            empty = declared(a={"kind": "fixed", "value": ""})
            import rfc8785

            return declared(a={"kind": "fixed", "value": "x" * (size - len(rfc8785.dumps(empty)))})

        self.installed(of(262_144))
        self.assertRefused(of(262_145))


class Signing(RangeCase):
    def test_the_digest(self):
        import rfc8785

        declaration = declared(a=NUMBER)
        raw = b"kinetic-trust-library/parameter-range-v1\x00" + rfc8785.dumps(declaration)
        for level, name in ((1, "sha256"), (2, "sha256"), (3, "sha384")):
            with self.subTest(level=level):
                self.assertEqual(
                    self.installed(declaration).digest(level),
                    f"{name}:{hashlib.new(name, raw).hexdigest()}",
                )
        for level in (0, 4, True, "1", None):
            with self.subTest(level=level), self.assertRaises(ValidationError):
                self.installed(declaration).digest(level)

    def test_a_wider_range_has_another_digest(self):
        found = {
            self.installed(declared(a={**NUMBER, **change})).digest(1)
            for change in ({}, {"maximum": 501}, {"minimum": -4})
        }
        self.assertEqual(len(found), 3)

    def test_it_can_not_be_changed_later(self):
        installed = self.installed(declared(a=NUMBER))
        with self.assertRaises(AttributeError):
            installed.range_bytes = b""


@unittest.skipUnless(
    all(find_spec(name) for name in ("rfc8785", "jsonschema", "cryptography")), "install v3-proofs"
)
class Evaluating(RangeCase):
    """A signed test, with the range or the parameters of one operation in its scope."""

    range = declared(a=NUMBER, b=TEXT)
    inside = {"a": 1, "b": "all"}

    level = 1

    def digest(self, value):
        import rfc8785

        name = "sha384" if self.level == 3 else "sha256"
        return f"{name}:{hashlib.new(name, rfc8785.dumps(value)).hexdigest()}"

    def segment(self, raw):
        return urlsafe_b64encode(raw).rstrip(b"=").decode()

    write = "urn:ktp:operation:write"

    def evaluate(
        self, *, sent, tested, ranges, named=None, asked=None, tested_for=write, others=()
    ):
        """Evaluate a request for ``write`` with the parameters ``sent``.

        ``tested``, ``named`` and ``asked`` are the digests in the test, in the profile
        and in the request. The test was made for the operation ``tested_for``. The
        profile has the operations of ``others`` too, each with its digest.
        """
        import rfc8785
        from cryptography.hazmat.primitives.asymmetric.ed448 import Ed448PrivateKey
        from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
        from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat
        from kinetic_trust_library.v3.installed_readiness import (
            AuthenticatedReadinessContext,
            InstalledReadinessVerifier,
        )

        operation = {
            "actor": "agent:guarantor:7gen:optimized:a1b2c3d4",
            "subject": "agent:guarantor:7gen:optimized:a1b2c3d4",
            "audience": "zone:alpha",
            "operation": self.write,
            "resource": "urn:ktp:resource:reports",
            "parameters": sent,
            "request_id": "request-1",
            "replay_domain": "urn:ktp:replay:1",
        }
        subject = {"agent_id": operation["actor"], "lineage_id": "lineage-1"}
        for name in ("software", "model", "configuration", "toolchain", "permissions"):
            subject[f"{name}_digest"] = self.digest(name)

        def scope(parameters_digest):
            return {
                "zone_id": "zone:alpha",
                "resource_id": operation["resource"],
                "environment_digest": self.digest("environment"),
                "parameters_digest": parameters_digest,
            }

        profile = {
            "profile_version": "ktp-readiness-profile-v1",
            "profile_id": "readiness-1",
            "version": 1,
            "conformance_level": self.level,
            "assessor_registry_digest": self.digest("registry"),
            "operations": [
                {
                    "operation_id": name,
                    "scope": scope(digest),
                    "assessment_spec_digest": self.digest("specification"),
                    "max_age_seconds": 300,
                    "required_checks": ["rollback"],
                    "assessor_ids": ["assessor-1"],
                }
                for name, digest in (*others, (self.write, named or tested))
            ],
        }
        policy = {"mode": "history-with-scoped-readiness-v1", "profile_id": "readiness-1"}
        policy |= {"version": 1, "digest": self.digest(profile)}
        deployment = {"standing_policy": policy}
        bound = {
            "deployment_profile_digest": self.digest(deployment),
            "readiness_profile_digest": self.digest(profile),
        }
        request = {
            "request_id": operation["request_id"],
            "subject": subject,
            "operation_id": operation["operation"],
            "scope": scope(asked or tested),
            **bound,
        }
        challenge = {
            "challenge_id": "challenge-1",
            "nonce": self.segment(bytes(range(32))),
            "issued_at": 900,
        }
        attestation = {
            "attestation_version": "ktp-readiness-attestation-v1",
            "attestation_id": "attestation-1",
            "subject": subject,
            **bound,
            "readiness_epoch": 1,
            "operation_id": tested_for,
            "scope": scope(tested),
            "challenge": challenge,
            "assessment_spec_digest": self.digest("specification"),
            "checks": [
                {
                    "check_id": "rollback",
                    "observed_at": 920,
                    "evidence_digest": self.digest("rollback"),
                }
            ],
            "assessed_at": 940,
            "issued_at": 945,
            "expires_at": 1200,
            "assessor_id": "assessor-1",
            "outcome": "passed",
        }
        if self.level == 3:
            private = Ed448PrivateKey.from_private_bytes(bytes(range(57)))
        else:
            private = Ed25519PrivateKey.from_private_bytes(bytes(range(32)))
        purpose = "ktp-readiness-attestation-v1"
        public = private.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)
        key = {
            "kid": "key-1",
            "subject": "assessor-1",
            "zone_id": "zone:alpha",
            "purpose": purpose,
            "alg": "EdDSA",
            "kty": "OKP",
            "crv": "Ed448" if self.level == 3 else "Ed25519",
            "x": self.segment(public),
            "revoked": False,
            "not_before": 800,
            "not_after": 2000,
        }
        head = self.segment(rfc8785.dumps({"alg": "EdDSA", "kid": "key-1", "typ": purpose}))
        signed = f"{head}.{self.segment(rfc8785.dumps(attestation))}"
        attestation["signature"] = f"{signed}.{self.segment(private.sign(signed.encode()))}"
        state = {
            "profile_id": "readiness-1",
            "profile_digest": self.digest(profile),
            "deployment_profile_digest": self.digest(deployment),
            "assessor_registry_digest": self.digest("registry"),
            "minimum_profile_version": 1,
            "readiness_epoch": 1,
            "active_attestation_digest": self.digest(attestation),
            "challenge": challenge,
            "checked_at": 1000,
            "status": "active",
        }

        class Source:
            def resolve(self, **_):
                parts = (request, state, {"key-1": key})
                return AuthenticatedReadinessContext(*map(rfc8785.dumps, parts))

        verifier = InstalledReadinessVerifier(
            rfc8785.dumps(deployment),
            rfc8785.dumps(profile),
            Source(),
            self.level,
            "zone:alpha",
            ranges,
        )
        return verifier.evaluate(
            rfc8785.dumps(attestation),
            actual_operation=operation,
            evaluated_at=1000,
            clock_healthy=True,
        ).reason

    def test_one_test_counts_for_everything_inside(self):
        found = self.installed(self.range)
        for sent in (self.inside, {"a": -3, "b": "a"}, {"a": 500, "b": "z - a"}):
            with self.subTest(sent=sent):
                more = {"tested": found.digest(self.level), "ranges": (found,)}
                self.assertEqual(self.evaluate(sent=sent, **more), "READINESS_VALID")

    def test_nothing_outside(self):
        found = self.installed(self.range)
        for sent in ({"a": 501, "b": "a"}, {"a": 1, "b": "A"}, {"a": 1}, {}, self.range):
            with self.subTest(sent=sent):
                more = {"tested": found.digest(self.level), "ranges": (found,)}
                self.assertEqual(self.evaluate(sent=sent, **more), "READINESS_INVALID")

    def test_without_a_range_only_the_exact_parameters(self):
        exact = {"tested": self.digest(self.inside), "ranges": ()}
        self.assertEqual(self.evaluate(sent=self.inside, **exact), "READINESS_VALID")
        for sent in ({"a": 2, "b": "all"}, {"a": 1}):
            with self.subTest(sent=sent):
                self.assertEqual(self.evaluate(sent=sent, **exact), "READINESS_INVALID")

    def test_a_range_that_is_not_installed(self):
        """Its digest is no digest of any parameters, not even of the range itself."""
        tested = self.installed(self.range).digest(self.level)
        for sent in (self.inside, self.range):
            with self.subTest(sent=sent):
                found = self.evaluate(sent=sent, tested=tested, ranges=())
                self.assertEqual(found, "READINESS_INVALID")

    def test_a_test_of_another_range(self):
        wide = self.installed(self.range)
        narrow = self.installed(declared(a={**NUMBER, "maximum": 5}, b=TEXT))
        for tested, asked in ((narrow, wide), (narrow, narrow), (wide, narrow)):
            with self.subTest(tested=tested, asked=asked):
                found = self.evaluate(
                    sent=self.inside,
                    named=wide.digest(self.level),
                    tested=tested.digest(self.level),
                    asked=asked.digest(self.level),
                    ranges=(wide,),
                )
                self.assertEqual(found, "READINESS_INVALID")

    def test_each_operation_has_its_own_range(self):
        low = self.installed(declared(a={**NUMBER, "minimum": 1, "maximum": 10}))
        high = self.installed(declared(a={**NUMBER, "minimum": 100, "maximum": 200}))
        low_digest, high_digest = low.digest(self.level), high.digest(self.level)
        other = "urn:ktp:operation:other"
        exact = self.digest({"a": 7})

        def reason(a, tested, other_has, **more):
            return self.evaluate(
                sent={"a": a}, tested=tested, others=[(other, other_has)], **more
            ).removeprefix("READINESS_")

        for ranges in ((low, high), (high, low)):
            with self.subTest(first=ranges[0].range_bytes):
                more = {"ranges": ranges}
                self.assertEqual(reason(5, low_digest, high_digest, **more), "VALID")
                self.assertEqual(reason(150, high_digest, low_digest, **more), "VALID")
                # Inside of the other one's range, whatever test and request name.
                self.assertEqual(reason(150, low_digest, high_digest, **more), "INVALID")
                more["named"] = low_digest
                self.assertEqual(reason(150, high_digest, high_digest, **more), "INVALID")
        # An operation without a range, beside one that has one.
        self.assertEqual(reason(7, exact, low_digest, ranges=(low,)), "VALID")
        self.assertEqual(reason(8, exact, low_digest, ranges=(low,)), "INVALID")
        more = {"ranges": (low,), "named": exact}
        self.assertEqual(reason(8, low_digest, low_digest, **more), "INVALID")
        # Two operations with one range still need a test each.
        more = {"ranges": (low,), "tested_for": other}
        self.assertEqual(reason(5, low_digest, low_digest, **more), "INVALID")

    def test_the_request_has_to_name_the_range(self):
        """Whoever makes the request object has to know what counts here."""
        found = self.installed(self.range)
        reason = self.evaluate(
            sent=self.inside,
            tested=found.digest(self.level),
            asked=self.digest(self.inside),
            ranges=(found,),
        )
        self.assertEqual(reason, "READINESS_INVALID")

    def test_which_ranges_can_be_installed(self):
        found = self.installed(self.range)
        other = self.installed(declared(a=NUMBER))
        good = {"sent": self.inside, "tested": found.digest(self.level)}
        for wrong in (
            (other,),
            (found, other),
            (found, found),
            [found],
            found,
            None,
            (found.range_bytes,),
            (self.range,),
        ):
            with self.subTest(wrong=wrong), self.assertRaises(ValidationError):
                self.evaluate(ranges=wrong, **good)


class EvaluatingAtLevel3(Evaluating):
    """Its digests are made with SHA-384."""

    level = 3


@unittest.skipUnless(
    all(find_spec(name) for name in ("rfc8785", "jsonschema", "cryptography")), "install v3-proofs"
)
class Deciding(RangeCase):
    """A range in a whole evaluation, from the evidence to the result."""

    range = declared(a=NUMBER)

    def evaluate(self, a, *, decision=None, human=None):
        """Evaluate a request with ``a``, and return its result and its deployment."""
        from dataclasses import replace

        from tests.unit.core._v3_human_fixture import human_fixture
        from tests.unit.core._v3_native_fixture import ZONE, NativeDeployment, digest

        found = self.installed(self.range)

        class Deployment(NativeDeployment):
            def _declare_readiness(self):
                self.operation["parameters"] = {"a": a}
                super()._declare_readiness()
                self.scope["parameters_digest"] = found.digest(self.level)
                self.deployment["standing_policy"]["digest"] = digest(self.readiness_profile)

            def _readiness(self):
                verifier, test, decide = super()._readiness()

                def sign(compact):
                    self.signed = decide(compact)
                    return decision or self.signed

                return replace(verifier, parameter_ranges=(found,)), test, sign

        def humans(operation, zone=ZONE, level=1):
            # The rules for humans always name exact parameters. Here they are the same
            # for each request, so that nothing else makes a difference.
            return human_fixture({**operation, "parameters": {"a": 1}}, zone, level)

        with patch("tests.unit.core._v3_human_fixture.human_fixture", humans):
            deployment = Deployment(level=1, requester=human)
        if human is not None:
            deployment.require_human_eligibility()
        return deployment.evaluate(), deployment

    def test_inside_and_outside(self):
        for a in (-3, 1, 500):
            with self.subTest(a=a):
                result, _ = self.evaluate(a)
                self.assertEqual(result.reason, "NATIVE_PREREQUISITES_VALID")
        result, _ = self.evaluate(501)
        self.assertEqual(result.readiness.reason, "READINESS_INVALID")
        self.assertNotEqual(result.reason, "NATIVE_PREREQUISITES_VALID")

    def test_the_signed_decision_names_only_the_range(self):
        """What the guide admits. Everything else is about the exact parameters."""
        _, one = self.evaluate(1)
        _, two = self.evaluate(500)
        self.assertEqual(one.signed, two.signed)
        exact = [each.body["association"]["request_digest"] for each in (one, two)]
        self.assertNotEqual(*exact)
        moved, _ = self.evaluate(500, decision=one.signed)
        self.assertEqual(moved.reason, "NATIVE_PREREQUISITES_VALID")

    def test_the_eligibility_of_a_human_stays_exact(self):
        result, _ = self.evaluate(1, human="urn:person:jo")
        self.assertEqual(result.reason, "NATIVE_PREREQUISITES_VALID")
        result, _ = self.evaluate(2, human="urn:person:jo")
        self.assertEqual(result.reason, "HUMAN_INVALID")


if __name__ == "__main__":
    unittest.main()
