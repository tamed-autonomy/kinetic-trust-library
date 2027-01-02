"""Strict shape prerequisite for the tagged software consumption artifact.

A parsed dictionary is not verified signature, current evidence or authority.
The bounded local parser rejects noncanonical encodings and float control tokens.
"""
from functools import lru_cache
from importlib.resources import files
import hashlib
import json
from kinetic_trust_library.errors import ValidationError
from .trust_proof_json import _parse_jcs_object
from .passed import Fitting
from .root_lifecycle import _time


SOFTWARE_SCHEMA_SHA256="b181df4c4da2feaf2a0dcdd61f90edcf3f2514edc4b01f88e07d4f9351dd5a7c"


@lru_cache(maxsize=1)
def software_decision_validator():
    from jsonschema import Draft202012Validator
    raw=files("kinetic_trust_library.v3").joinpath("schemas/software-substrate-decision.json").read_bytes()
    if hashlib.sha256(raw).hexdigest()!=SOFTWARE_SCHEMA_SHA256:
        raise ValidationError("software decision schema differs from pinned RFC v3.0.0 schema")
    schema=json.loads(raw);Draft202012Validator.check_schema(schema)
    return Draft202012Validator(schema)


_FITS=Fitting(software_decision_validator)


def parse_software_decision(raw):
    if type(raw) is not bytes or len(raw)>262144:
        raise ValidationError("software decision requires bounded immutable canonical bytes")
    body=_parse_jcs_object(raw)
    if not _FITS(body):
        raise ValidationError("software decision does not satisfy the installed proposal schema")
    if any(not _time(body[k]) for k in ("consumption_epoch","evaluated_at","expires_at")) or body["consumption_epoch"]==0:
        raise ValidationError("software decision control fields require safe integer tokens")
    if any(not _time(c["max"]) for c in body["result"]["tightenedConstraints"]["ceilings"]):
        raise ValidationError("software decision magnitude counts require safe integer tokens")
    return body
