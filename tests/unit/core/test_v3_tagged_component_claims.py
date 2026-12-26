"""Hermetic component metadata examples, never a release claim checker.

The RFC's fictional tag maps paths to symbolic digests. There are no network
lookups, real releases, execution reports or installed feature declarations.
The profile index determines mandatory base suites. Conditional applicability,
report contents and independent reproduction require separate evidence.
"""

import hashlib
from importlib.resources import files
from importlib.util import find_spec
import json
from pathlib import Path
import unittest

from kinetic_trust_library.v3.schema_formats import installed_format_checker


_SPEC = Path(__file__).parents[3] / "spec/proposals"
_INDEX = "specifications/conformance/component-profiles-v1.json"
_TAG = "v0.0.0-claim-fixture"
_ROLES = {
    "core-evaluation-v1": ("CP-CORE", "execution"),
    "trust-proof-verifier-v1": ("CP-PROOF", "execution"),
    "oracle-issuer-v1": ("CP-ORACLE", "runtime"),
    "evaluator-pdp-v1": ("CP-PDP", "runtime"),
    "pep-enforcement-v1": ("CP-PEP", "runtime"),
    "flight-recorder-v1": ("CP-AUDIT", "runtime"),
    "transport-federation-v1": ("CP-TRANSPORT", "runtime"),
}


def pinned(path, expected):
    raw = path.read_bytes()
    if hashlib.sha256(raw).hexdigest() != expected:
        raise AssertionError(f"component artifact differs from RFC v3.0.0: {path.name}")
    return json.loads(raw)


def consistent_metadata(claim, validator, registry, profiles):
    """Resolve only fictional release inventory and report metadata bindings."""
    if not validator.is_valid(claim):
        return False
    artifacts = registry.get(claim["release"])
    if not artifacts or _INDEX not in artifacts:
        return False
    profile = profiles[claim["profile"]]
    if not set(profile["schemas"]).issubset(artifacts):
        return False
    paths = set()
    for entry in claim["suite_versions"]:
        path = entry["path"]
        if (path in paths or not path.startswith("specifications/conformance/") or path == _INDEX
                or entry["tag"] != claim["release"] or artifacts.get(path) != entry["digest"]):
            return False
        paths.add(path)
    if not set(profile["suites"]).issubset(paths):
        return False

    kinds = set()
    for report in claim["evidence"]:
        if (report["implementation_build"] != claim["implementation"]["build"]
                or report["declaration_digest"] != claim["declaration_digest"]):
            return False
        kinds.add(report["kind"])
    if claim["status"] in ("tested", "independently reproduced") and profile["evidence"] not in kinds:
        return False
    return claim["status"] != "independently reproduced" or "independent" in kinds


@unittest.skipUnless(find_spec("jsonschema"), "install v3-proofs")
class TaggedComponentClaimTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        from jsonschema import Draft202012Validator

        schema = pinned(
            files("kinetic_trust_library.v3").joinpath("schemas/component-claim.json"),
            "d25069c844ba9cecadef7bf47883c8a5ac569dcc6c0b70c6190165d692f122b6",
        )
        Draft202012Validator.check_schema(schema)
        cls.validator = Draft202012Validator(schema, format_checker=installed_format_checker())
        cls.index = pinned(
            _SPEC / Path(_INDEX).name,
            "316f16b0ea90328de17dd04408455813b0e0a5ac14ff205c1e44a3caccd1a5bd",
        )
        cls.profiles = {item["id"]: item for item in cls.index["profiles"]}
        suite = pinned(
            _SPEC / "component-claims-v1.json",
            "6c7cf252a497327f7c8f67351f032b9759aefb481d7fb406607e4631c576da2d",
        )
        cls.registry, cls.cases = suite["test_registry"], suite["vectors"]

    def test_seven_roles_resolve_in_the_fictional_inventory(self):
        self.assertEqual(set(self.registry), {_TAG})
        self.assertEqual(self.index["index_version"], "component-profiles-v1")
        self.assertEqual(len(self.index["profiles"]), len(_ROLES))
        self.assertEqual(set(self.profiles), set(_ROLES))
        self.assertCountEqual(self.validator.schema["properties"]["profile"]["enum"], _ROLES.keys())
        required = {_INDEX}
        for role, profile in self.profiles.items():
            with self.subTest(role=role):
                clause, kind = _ROLES[role]
                self.assertEqual(profile["requirements"], [clause])
                self.assertEqual(profile["evidence"], kind)
                self.assertTrue(profile["exclusions"])
                groups = [profile["schemas"], profile["suites"], *profile.get("conditional_suites", {}).values()]
                for paths in groups:
                    self.assertTrue(paths)
                    self.assertEqual(len(paths), len(set(paths)))
                    required.update(paths)
        self.assertEqual(required, set(self.registry[_TAG]))
        for digest in self.registry[_TAG].values():
            self.assertRegex(digest, r"^sha256:[0-9a-f]{64}\Z")

    def test_tagged_metadata_outcomes(self):
        accepted_roles = set()
        for case in self.cases:
            with self.subTest(case=case["id"]):
                claim = case["claim"]
                accepted = consistent_metadata(claim, self.validator, self.registry, self.profiles)
                self.assertIs(accepted, case["accepted"])
                if accepted and claim["status"] == "tested":
                    accepted_roles.add(claim["profile"])
        self.assertEqual(accepted_roles, set(_ROLES))

    def test_missing_index_or_required_schema_blocks_resolution(self):
        claim = self.cases[0]["claim"]
        self.assertTrue(consistent_metadata(claim, self.validator, self.registry, self.profiles))
        for path in (_INDEX, *self.profiles[claim["profile"]]["schemas"]):
            with self.subTest(missing=path):
                inventory = self.registry[_TAG].copy()
                del inventory[path]
                self.assertFalse(consistent_metadata(claim, self.validator, {_TAG: inventory}, self.profiles))
