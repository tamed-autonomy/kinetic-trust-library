"""The limits of a number are converted like the number itself."""

import unittest
from decimal import Decimal

from kinetic_trust_library._decimal import as_decimal
from kinetic_trust_library.errors import ConfigurationError, ValidationError


class DecimalLimits(unittest.TestCase):
    def test_a_limit_can_have_every_kind_of_a_number(self):
        for low, high in ((0, 1), (0.0, 1.0), ("0", "1"), (Decimal(0), Decimal(1)), (-1, 1000)):
            with self.subTest(low=low, high=high):
                within = {"name": "share", "minimum": low, "maximum": high}
                for value in (low, high, 0.5):
                    self.assertEqual(as_decimal(value, **within), Decimal(str(value)))
                with self.assertRaisesRegex(ValidationError, "share is below its minimum"):
                    as_decimal(-1.5, **within)
                with self.assertRaisesRegex(ValidationError, "share is above its maximum"):
                    as_decimal(1000.5, **within)

    def test_a_limit_that_is_no_number(self):
        for wrong in (True, False, "one", [1], float("nan"), 10**34):
            for name in ("minimum", "maximum"):
                with self.subTest(wrong=wrong, name=name):
                    with self.assertRaisesRegex(ValidationError, f"share {name}"):
                        as_decimal(0.5, name="share", **{name: wrong})

    def test_limits_the_wrong_way_round(self):
        with self.assertRaises(ConfigurationError):
            as_decimal(0.5, name="share", minimum=1, maximum=0)


if __name__ == "__main__":
    unittest.main()
