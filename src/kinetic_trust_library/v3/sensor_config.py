"""Hold the installed sensor configurations to the deployment they serve.

KTP-SENSORS 2.2 configures each Risk Factor's feeds, and the deployment profile
says which signals those feeds populate. Together they fix every slot, its
order, freshness limit and scale before a reading arrives. Soul feeds are asked
under a separate contract, and demand is never a sensor.
"""

from __future__ import annotations

from dataclasses import dataclass
from functools import lru_cache
from importlib.resources import files
import json

from kinetic_trust_library._decimal import as_decimal
from kinetic_trust_library.errors import ValidationError

from .factor_aggregation import factor_weights
from .feed_evidence import ReadingScale
from .passed import Passed
from .root_lifecycle import _time
from .schema_formats import installed_format_checker
from .trust_proof_json import _parse_jcs_object


# Every other catalogue type is a category, a text or a moment, so only the
# source can say where such a reading lies between 0 and 1.
_NUMERIC = ("int", "float", "duration")
# Configurations that fit the RFC's schema.
_VALID = Passed()


@lru_cache(maxsize=1)
def _validator():
    try:
        from jsonschema import Draft202012Validator
    except ImportError as exc:
        raise ValidationError("v3 sensor configuration support is unavailable") from exc
    schema = json.loads(
        files("kinetic_trust_library.v3")
        .joinpath("schemas/sensor-config-v3.json")
        .read_text(encoding="utf-8")
    )
    return Draft202012Validator(schema, format_checker=installed_format_checker())


def validate_sensor_factor_config(configuration: dict[str, object]) -> bool:
    """Report whether a candidate matches the RFC's closed configuration schema.

    This checks shape only. installed_signal_slots checks it against a deployment.
    """
    if type(configuration) is not dict:
        return False
    return _validator().is_valid(configuration)


@dataclass(frozen=True, slots=True)
class ConfiguredFeed:
    """One configured feed, as it populates one signal."""
    name: str
    enabled: bool
    stale_threshold_ms: int
    independence_group: str | None
    # None where only the source can normalize the reading.
    scale: ReadingScale | None


def effective_stale_threshold(feed: dict) -> int:
    """Return how old a feed's reading may be, in milliseconds (KTP-SENSORS 6.1)."""
    interval, declared = feed.get("refresh_interval_ms"), feed.get("stale_threshold_ms")
    if not _time(interval) or not _time(5 * interval):
        raise ValidationError("a feed without a usable refresh interval has no freshness rule")
    default = 5 * interval
    if declared is None or declared <= default:
        return default if declared is None else declared
    if interval == 0:
        raise ValidationError("a feed read on demand keeps no observation, so its stale threshold is 0")
    reason = feed.get("stale_threshold_reason")
    if type(reason) is not str or not reason.strip():
        raise ValidationError("a stale threshold above five refresh intervals needs its stale_threshold_reason")
    return declared


def _scale(signal: str, feed: dict, deployment: dict) -> ReadingScale | None:
    """Return the feed's scale for a signal, or None if its source normalizes."""
    from .deployment_declaration import _resources
    zero_one, kind = _resources()[1][signal]
    rule, declared = deployment.get("normalization", {}).get(signal), feed.get("normalization", {})
    if kind not in _NUMERIC or (rule is not None and rule["method"] != "min-max"):
        if declared:
            raise ValidationError("this Library cannot apply a scale to a signal that its source normalizes")
        return None
    ends = [declared.get("min"), declared.get("max")]
    if ends == [None, None] and zero_one is not None and rule is None:
        ends = [0, 1]
    if None in ends:
        raise ValidationError("a numeric signal needs a scale with the raw values that mean 0 and 1")
    invert, clamp = declared.get("invert", False), declared.get("clamp", True)
    source_range = ends
    if rule is not None:
        # A relying party calculates the mapping from the declaration, so it must say all of it.
        parameters = rule.get("parameters", {})
        unknown = set(parameters) - {"source_range", "invert", "clamp", "edge_value_normalization"}
        if unknown:
            raise ValidationError("this Library cannot apply the declared min-max parameter " + min(unknown))
        if "source_range" not in parameters:
            raise ValidationError("a declared min-max mapping requires its source_range")
        source_range = parameters["source_range"]
        if parameters.get("invert", False) is not invert or parameters.get("clamp", True) is not clamp:
            raise ValidationError("a feed's scale differs from the deployment's declared invert or clamp")
    if (type(source_range) is not list or any(type(end) not in (int, float) for end in source_range)
            or [as_decimal(end, name="source range") for end in source_range]
            != [as_decimal(end, name="scale end") for end in ends]):
        raise ValidationError("a feed's scale differs from the deployment's declared source range")
    return ReadingScale(*ends, invert, clamp)


def _factor_slots(configuration: dict, deployment: dict) -> dict[str, tuple[ConfiguredFeed, ...]]:
    factor = deployment["risk_factors"][configuration["dimension"]]
    signals, declared = factor["signals"], deployment.get("feeds", {})
    feeds = {feed["id"]: feed for feed in configuration["feeds"]}
    if len(feeds) != len(configuration["feeds"]):
        raise ValidationError("a sensor configuration lists a feed twice")
    populating = {signal: [name for name, feed in declared.items() if signal in feed["populates"]] for signal in signals}
    if set(feeds) != {name for names in populating.values() for name in names}:
        raise ValidationError("configured feeds must be the deployment's declared feeds for the Risk Factor")
    if any(feed.get(member) != declared[name].get(member) for name, feed in feeds.items()
           for member in ("independence_group", "independence_evidence")):
        raise ValidationError("a feed's independence differs between its configuration and the deployment")
    if configuration.get("aggregation", "weighted_average") != factor["aggregation"]["method"]:
        raise ValidationError("a sensor configuration names another aggregation than the deployment")
    slots = configuration.get("aggregation_slots")
    if slots is None:
        if any(len(names) > 1 for names in populating.values()):
            raise ValidationError("several feeds for one signal need an aggregation slot that gives their order")
        order = populating
    else:
        order = {slot["id"]: slot["alternatives"] for slot in slots}
        weights = dict(zip(signals, factor_weights(factor["aggregation"], len(signals))))
        if (len(order) != len(slots) or set(order) != set(signals)
                or any(as_decimal(slot["weight"], name="slot weight") != weights[slot["id"]] for slot in slots)
                or any(set(order[signal]) != set(names) for signal, names in populating.items())):
            raise ValidationError("aggregation slots must repeat the deployment's signals, weights and feeds")
    used = [name for names in order.values() for name in names]
    if len(set(used)) != len(used):
        raise ValidationError("one feed would fill two slots of a Risk Factor")
    return {signal: tuple(ConfiguredFeed(
        name, feeds[name]["enabled"], effective_stale_threshold(feeds[name]), feeds[name].get("independence_group"),
        _scale(signal, feeds[name], deployment)) for name in order[signal]) for signal in signals}


def installed_signal_slots(
    configurations: tuple[bytes, ...], deployment: dict,
) -> dict[str, dict[str, tuple[ConfiguredFeed, ...]]]:
    """Return each factor's signals with their feeds in order, or refuse.

    ``deployment`` is a parsed declaration whose environment sections are valid.
    A signal that no feed populates stays in the result with no feeds.
    """
    if type(configurations) is not tuple or any(type(raw) is not bytes for raw in configurations):
        raise ValidationError("sensor configurations must be a tuple of immutable JCS bytes")
    installed, known = {}, {}
    for raw in configurations:
        configuration = _parse_jcs_object(raw)
        if raw not in _VALID:
            if not validate_sensor_factor_config(configuration):
                raise ValidationError("invalid v3 sensor configuration")
            _VALID.add(raw)
        factor = configuration["dimension"]
        if factor in installed or factor not in deployment["risk_factors"]:
            raise ValidationError("each Risk Factor needs exactly one sensor configuration")
        installed[factor] = _factor_slots(configuration, deployment)
        for feed in configuration["feeds"]:
            # A feed may count differently in each factor, but it is one source.
            shared = {name: value for name, value in feed.items() if name not in ("normalization", "weight")}
            if known.setdefault(feed["id"], shared) != shared:
                raise ValidationError("two sensor configurations contradict each other about one feed")
    if set(installed) != set(deployment["risk_factors"]):
        raise ValidationError("each Risk Factor needs exactly one sensor configuration")
    return installed


def same_configurations(read_under: tuple[bytes, ...], selected: tuple[bytes, ...] | None) -> bool:
    """Tell whether two installations name the same configurations, in any order."""
    return selected is not None and sorted(read_under) == sorted(selected)


__all__ = ["ConfiguredFeed", "effective_stale_threshold", "installed_signal_slots", "same_configurations",
           "validate_sensor_factor_config"]
