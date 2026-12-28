"""Every module loads by itself, and no import names a module that is not there."""
import ast
from importlib.util import find_spec, resolve_name
from pathlib import Path
import subprocess
import sys
import unittest

import kinetic_trust_library


PACKAGE = Path(kinetic_trust_library.__file__).resolve().parent


def module_name(source):
    parts = source.relative_to(PACKAGE.parent).with_suffix("").parts
    return ".".join(parts[:-1] if parts[-1] == "__init__" else parts)


class NativeImportIsolationTests(unittest.TestCase):
    @unittest.skipUnless(all(find_spec(name) for name in ("rfc8785", "jsonschema", "cryptography")), "install v3-proofs")
    def test_every_module_loads_in_a_fresh_interpreter(self):
        names = [module_name(source) for source in sorted(PACKAGE.rglob("*.py"))]
        self.assertIn("kinetic_trust_library.v3.api", names)
        script = "import importlib, sys\nfor name in sys.argv[1:]: importlib.import_module(name)\n"
        result = subprocess.run(
            [sys.executable, "-c", script, *names], capture_output=True, text=True,
            env={"PYTHONPATH": str(PACKAGE.parent), "PYTHONDONTWRITEBYTECODE": "1"},
        )
        self.assertEqual(result.returncode, 0, result.stderr)

    def test_every_import_of_this_package_names_a_module_that_exists(self):
        # A deferred import inside a function would otherwise fail only when it is called.
        missing, checked = [], 0
        for source in sorted(PACKAGE.rglob("*.py")):
            name = module_name(source)
            package = name if source.name == "__init__.py" else name.rpartition(".")[0]
            for node in ast.walk(ast.parse(source.read_text(encoding="utf-8"))):
                if isinstance(node, ast.ImportFrom):
                    targets = [resolve_name("." * node.level + (node.module or ""), package)]
                elif isinstance(node, ast.Import):
                    targets = [alias.name for alias in node.names]
                else:
                    continue
                for target in targets:
                    if target.partition(".")[0] != "kinetic_trust_library":
                        continue
                    checked += 1
                    try:
                        found = find_spec(target) is not None
                    except ModuleNotFoundError:
                        found = False
                    if not found:
                        missing.append((name, node.lineno, target))
        self.assertGreater(checked, 100)
        self.assertEqual(missing, [])


if __name__ == "__main__":
    unittest.main()
