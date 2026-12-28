"""One import place holds everything a product needs to install the evaluator."""
import ast
import contextlib
import hashlib
from importlib import import_module
from importlib.util import find_spec
import inspect
import io
from pathlib import Path
import pkgutil
import re
import unittest

import kinetic_trust_library
from kinetic_trust_library import v3
from kinetic_trust_library.v3 import api

FIXTURES = ("_v3_native_fixture.py", "_v3_breach_fixture.py", "_v3_declaration_fixture.py", "_v3_frost_fixture.py")


def installable():
    """Checkers, the evidence that sources hand to them, and the failures sources may raise."""
    for module in pkgutil.iter_modules(v3.__path__):
        if module.name.startswith("_") or module.name == "api":
            continue
        for name, member in vars(import_module(f"{v3.__name__}.{module.name}")).items():
            if (inspect.isclass(member) and member.__module__ == f"{v3.__name__}.{module.name}"
                    and not name.startswith("_")
                    and (name.startswith(("Installed", "Authenticated")) or issubclass(member, Exception))):
                yield name, member


class PublicSurfaceTests(unittest.TestCase):
    def test_every_installable_name_is_public(self):
        found = dict(installable())
        self.assertGreater(len(found), 100)
        self.assertEqual([], sorted(name for name, member in found.items() if getattr(api, name, None) is not member))

    def test_both_import_places_offer_the_same_names(self):
        self.assertEqual(len(api.__all__), len(set(api.__all__)))
        for name in api.__all__:
            self.assertIs(getattr(kinetic_trust_library, name), getattr(api, name), name)
        self.assertEqual(set(kinetic_trust_library.__all__) - set(api.__all__), {"validate_absolute_uri", "__version__"})

    def test_the_readme_example_runs_and_prints_what_it_says(self):
        text = (Path(__file__).parents[3] / "README.md").read_text(encoding="utf-8")
        example, = re.findall(r"```python\n(.*?)```", text, re.DOTALL)
        output = io.StringIO()
        with contextlib.redirect_stdout(output):
            exec(compile(example, "README.md", "exec"), {})
        self.assertEqual(output.getvalue().strip(), re.search(r"\)   # (.*)", example)[1])

    def test_the_package_keeps_no_second_partial_list(self):
        """`kinetic_trust_library.v3` once offered 28 names, some of them absent from the API."""
        self.assertFalse(hasattr(v3, "__all__"))

    @unittest.skipUnless(find_spec("rfc8785"), "install v3-proofs")
    def test_profile_digest_covers_the_canonical_value(self):
        # {"a":1,"b":[true,null]} in RFC 8785 form, whatever the member order.
        canonical = b'{"a":1,"b":[true,null]}'
        for algorithm in ("sha256", "sha384"):
            self.assertEqual(f"{algorithm}:{hashlib.new(algorithm, canonical).hexdigest()}",
                             api.digest_canonical_value({"b": [True, None], "a": 1.0}, algorithm=algorithm))
        for value, algorithm in (({}, "md5"), ({"a": float("nan")}, "sha256"), ({"a": object()}, "sha256"), ({1: 2}, "sha256")):
            with self.subTest(value=value, algorithm=algorithm), self.assertRaises(api.ValidationError):
                api.digest_canonical_value(value, algorithm=algorithm)

    def test_a_complete_deployment_needs_public_names_only(self):
        """The shared fixture installs every required checker, so its imports are the measure."""
        missing = set()
        for name in FIXTURES:
            for node in ast.walk(ast.parse((Path(__file__).parent / name).read_text())):
                if isinstance(node, ast.ImportFrom) and node.module.startswith("kinetic_trust_library"):
                    missing |= {(name, item.name) for item in node.names if item.name not in api.__all__}
        self.assertEqual(set(), missing)


if __name__ == "__main__":
    unittest.main()
