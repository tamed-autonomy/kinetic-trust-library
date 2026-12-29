"""One way to write canonical JSON, which gives what the rfc8785 package gives."""

import json
import math
import random
import struct
import unittest
from enum import Enum
from importlib.util import find_spec
from unittest.mock import patch

from kinetic_trust_library.v3.api import canonical_json

if find_spec("rfc8785"):
    import rfc8785


class Word(str, Enum):
    ONE = "one"


# Characters where two writers could differ: escapes, the end of ASCII, the line
# separators of JavaScript, both sides of the surrogates, and beyond them.
LETTERS = [chr(n) for n in range(0x21)] + list('"\\/aZ~\x7f\x80\xe9\u2028\u2029')
LETTERS += ["\ud7ff", "\ue000", "\ufeff", "\uffff", "\U00010000", "\U0010ffff"]


@unittest.skipUnless(find_spec("rfc8785"), "install v3-proofs")
class CanonicalJson(unittest.TestCase):
    def same(self, value):
        self.assertEqual(canonical_json(value), rfc8785.dumps(value))

    def test_every_kind_of_value(self):
        for value in (
            *(None, True, False, 0, -1, 2**53 - 1, 1 - 2**53, "", "text", [], {}),
            {"b": [1, {"a": None}], "a": {"z": [], "y": {}}, "A": "é"},
            [[1, 2], (3, 4), {"tuple": (5,)}],
            {"word": Word.ONE, Word.ONE: 1},
        ):
            with self.subTest(value=value):
                self.same(value)

    def test_each_letter_in_a_text_and_in_a_name(self):
        for letter in LETTERS:
            with self.subTest(letter=hex(ord(letter))):
                self.same([letter])
                self.same({letter: 1, "a": 2, letter + "a": 3})

    def test_names_are_ordered_by_their_utf_16_form(self):
        """By code point, the last two would be the other way round."""
        value = {"\ue000": 1, "\U00010000": 2, "a": 3}
        self.same(value)
        self.assertEqual(list(json.loads(canonical_json(value)).values()), [3, 2, 1])

    def test_numbers_as_javascript_writes_them(self):
        edges = [1e-7, 1e-6, 1e-5, 9.999e-5, 1e-4, 0.1, 0.95, 1.5, 36.533090129384]
        edges += [1e14 + 0.5, 1e15, 1e16, 123456789012345680.0, 1e20, 1e21, 1.5e300]
        edges += [5e-324, 0.0, -0.0, 1.0, 100.0, 2.0**53]
        for number in edges:
            for near in (number, math.nextafter(number, 0), math.nextafter(number, 1e9)):
                with self.subTest(number=near):
                    self.same([near, -near])

    def test_what_has_no_canonical_form(self):
        endless = []
        endless.append(endless)
        for value in (
            *(math.nan, math.inf, -math.inf, 2**53, -(2**53), {1: 2}, {None: 1}),
            *("\ud800", {"\udfff": 1}, {1, 2}, b"bytes", object()),
        ):
            for whole in (value, [value], {"in": value}):
                with self.subTest(value=repr(whole)):
                    with self.assertRaises(Exception) as theirs:
                        rfc8785.dumps(whole)
                    with self.assertRaises(type(theirs.exception)):
                        canonical_json(whole)
        with self.assertRaises(RecursionError):
            canonical_json(endless)

    def test_many_values_at_random(self):
        chance = random.Random(8785)

        def number():
            bits = struct.pack(">Q", chance.getrandbits(64))
            found = struct.unpack(">d", bits)[0]
            return found if math.isfinite(found) else 0.25

        def text():
            return "".join(chance.choices(LETTERS, k=chance.randrange(5)))

        def value(depth):
            kinds = 5 if depth == 0 else 7
            match chance.randrange(kinds):
                case 0:
                    return chance.choice([None, True, False])
                case 1:
                    return chance.randint(1 - 2**53, 2**53 - 1)
                case 2:
                    return number()
                case 3:
                    return chance.uniform(-1000, 1000)
                case 4:
                    return text()
                case 5:
                    return [value(depth - 1) for _ in range(chance.randrange(5))]
                case _:
                    size = chance.randrange(5)
                    return {text(): value(depth - 1) for _ in range(size)}

        for turn in range(3000):
            found = value(4)
            with self.subTest(turn=turn):
                self.same(found)

    def test_usual_evidence_does_not_need_the_slow_writer(self):
        """It is most of the work of a decision, so it has to stay fast."""
        evidence = {"history": [{"friction": 0.95, "id": "é-1", "n": 5, "ok": True}]}
        expected = rfc8785.dumps(evidence)
        with patch.object(rfc8785, "dumps", side_effect=AssertionError):
            self.assertEqual(canonical_json(evidence), expected)


if __name__ == "__main__":
    unittest.main()
