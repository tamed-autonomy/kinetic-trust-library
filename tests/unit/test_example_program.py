"""The sample program builds a complete evaluator from public names only."""
import ast
from importlib.util import find_spec
import os
from pathlib import Path
import subprocess
import sys
import tomllib
import unittest

import kinetic_trust_library

ROOT = Path(__file__).resolve().parents[2]
SAMPLE = ROOT / "examples/evaluate_one_action.py"
INSTALLED = all(find_spec(name) for name in ("rfc8785", "jsonschema", "cryptography"))


class SampleProgramTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tree = ast.parse(SAMPLE.read_text(encoding="utf-8"))

    def test_it_uses_only_names_that_the_package_exports(self):
        used = {node.attr for node in ast.walk(self.tree)
                if isinstance(node, ast.Attribute) and isinstance(node.value, ast.Name) and node.value.id == "ktp"}
        self.assertGreater(len(used), 40)
        self.assertEqual([], sorted(used - set(kinetic_trust_library.__all__)))

    def test_it_imports_nothing_else_of_the_package_and_no_test_code(self):
        modules = {alias.name for node in ast.walk(self.tree) if isinstance(node, ast.Import) for alias in node.names}
        modules |= {node.module for node in ast.walk(self.tree) if isinstance(node, ast.ImportFrom)}
        outside = {name for name in modules if name.split(".")[0] not in sys.stdlib_module_names}
        self.assertEqual({name.split(".")[0] for name in outside}, {"kinetic_trust_library", "cryptography", "rfc8785"})
        self.assertEqual([name for name in outside if name.startswith("kinetic_trust_library.")], [])

    def test_the_source_distribution_carries_it(self):
        settings = tomllib.loads((ROOT / "pyproject.toml").read_text(encoding="utf-8"))
        self.assertIn("examples", settings["tool"]["hatch"]["build"]["targets"]["sdist"]["only-include"])

    @unittest.skipUnless(INSTALLED, "install v3-proofs")
    def test_it_runs_on_its_own_and_prints_each_outcome(self):
        done = subprocess.run([sys.executable, str(SAMPLE)], capture_output=True, text=True, timeout=120,
                              env=dict(os.environ, PYTHONPATH=str(ROOT / "src")))
        self.assertEqual((done.returncode, done.stderr), (0, ""))
        self.assertEqual(done.stdout.splitlines(), [
            "A small action: NATIVE_PREREQUISITES_VALID (stable)",
            "The same action while the zone is under attack: NATIVE_EVALUATION_RESTRICTED (silent_veto)",
            "A larger action: SUPERVISION_REQUIRED (regulated)",
            "The larger action with an approval: NATIVE_PREREQUISITES_VALID (regulated)",
            "Not installed here: adjudication, federation, human_eligibility, normative_demand, readiness_threshold",
        ])


if __name__ == "__main__":
    unittest.main()
